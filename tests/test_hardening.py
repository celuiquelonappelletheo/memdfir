import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from analyzer.connector.base import ConnectorError
from analyzer.connector.elk.connector import ELKConnector
from analyzer.connector.elk.elastic import ElasticConnector
from analyzer.connector.elk.kibana.base import KibanaError
from analyzer.connector.elk.kibana.client import KibanaClient
from analyzer.core.io import read_json
from analyzer.core.reports import write_connector_report
from analyzer.investigation import flatten
from analyzer.terminal import clean


class HardeningTests(unittest.TestCase):
    def test_tls_verification_is_independent_and_defaults_to_enabled(self):
        for config, es, kb in [
            ({}, True, True),
            ({"ELASTIC_VERIFY_CERTS": "false"}, False, True),
            ({"KIBANA_VERIFY_CERTS": "off"}, True, False),
            ({"ELASTIC_VERIFY_CERTS": "0", "KIBANA_VERIFY_CERTS": "no"}, False, False),
        ]:
            with self.subTest(config=config), patch("analyzer.connector.elk.connector.ElasticConnector") as elastic, \
                    patch("analyzer.connector.elk.kibana.KibanaClient") as kibana:
                c = ELKConnector.from_env(dict(config, ELASTIC_URL="https://es.test", KIBANA_URL="https://kb.test"))
                c._kbn()
                self.assertIs(elastic.call_args.kwargs["verify_certs"], es)
                self.assertIs(kibana.call_args.kwargs["verify_certs"], kb)
                c.close()

    def test_invalid_tls_flags_fail_before_client_creation(self):
        for key in ("ELASTIC_VERIFY_CERTS", "KIBANA_VERIFY_CERTS"):
            for value in ("", "ture", "unknown"):
                with self.subTest(key=key, value=value), patch("analyzer.connector.elk.connector.ElasticConnector") as client:
                    with self.assertRaisesRegex(ValueError, key):
                        ELKConnector.from_env({"ELASTIC_URL": "https://es.test", key: value})
                    client.assert_not_called()

    def test_kibana_rejects_unsafe_urls(self):
        for url in ("file:///tmp/test", "https://name@example.test", "https://host/?key=value",
                    "https://example.test\n", "https:///no-host"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                KibanaClient(url)
            with self.subTest(url=url), self.assertRaises(ConnectorError):
                ElasticConnector(url)

    def test_kibana_rejects_redirects_and_does_not_echo_errors(self):
        client = KibanaClient("https://example.test", api_key="fixture")
        for code in (302, 401, 500):
            error = HTTPError(client.url, code, "sensitive", {}, io.BytesIO(b"sensitive"))
            with patch.object(client._opener, "open", side_effect=error) as send:
                with self.assertRaises(KibanaError) as result:
                    client.status()
                self.assertNotIn("sensitive", str(result.exception))
                send.assert_called_once()

    def test_redirect_handler_never_builds_a_follow_up_request(self):
        from analyzer.connector.elk.kibana.client import _NoRedirect
        from urllib.request import Request
        request = Request("https://example.test", headers={"Authorization": "ApiKey fixture"})
        for status in (301, 302, 303, 307, 308):
            self.assertIsNone(_NoRedirect().redirect_request(
                request, None, status, "", {}, "https://other.invalid"))

    def test_rejected_records_do_not_leave_bulk_client(self):
        client = ElasticConnector("http://localhost:9200")
        error = {"index": {"error": {"type": "sensitive", "reason": "sensitive"}, "data": "sensitive"}}
        with patch("elasticsearch.helpers.bulk", return_value=(0, [error])):
            report = client.ingest_docs([{}], "test")
        self.assertNotIn("sensitive", json.dumps(report))
        self.assertEqual(len(report["errors"]), 1)

    def test_redirected_report_directory(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "separate"
            target.mkdir()
            try:
                (Path(root) / "connectors").symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks are unavailable")
            with self.assertRaises(ValueError):
                write_connector_report(root, "elk", "ingest", {})
            self.assertEqual(list(target.iterdir()), [])

    def test_reports_never_overwrite_each_other(self):
        with tempfile.TemporaryDirectory() as root:
            a = write_connector_report(root, "elk", "ingest", {"ok": 1})
            b = write_connector_report(root, "elk", "ingest", {"ok": 2})
            self.assertNotEqual(a, b)
            self.assertEqual(read_json(a)["result"]["ok"], 1)
            with self.assertRaises(ValueError):
                write_connector_report(root, "../other", "ingest", {})

    def test_corrupt_inputs(self):
        for data in ({}, "bad", [{"__children": {}}]):
            with self.assertRaises(ValueError):
                list(flatten(data))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "nested.json"
            path.write_text("[" * 5000 + "]" * 5000, encoding="utf8")
            with self.assertRaises(ValueError):
                read_json(path)

    def test_terminal_sanitizes_evidence(self):
        self.assertEqual(clean("test\x1b\n\u202e"), "test   ")
