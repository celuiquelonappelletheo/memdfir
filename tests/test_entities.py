import json
from pathlib import Path
import tempfile
import unittest

from analyzer.core.context import NormalizationContext
from analyzer.entities import documents
from analyzer.connector.elk.elastic import bulk_actions


class EntityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.files = {}

    def put(self, source, records):
        self.files[source] = self.root / (source + ".json")
        self.files[source].write_text(json.dumps(records), encoding="utf8")

    def test_lifetimes(self):
        self.put("psscan", [
            {"PID": 7, "CreateTime": "2023-01-01", "ExitTime": "2023-01-02"},
            {"PID": 7, "CreateTime": "2023-01-03"}])
        self.put("netscan", [{"PID": 7, "Created": t} for t in
                             ("2023-01-01T04:00:00Z", "2023-01-02T03:00:00Z", None)])
        self.put("privileges", [{"PID": 7, "Attributes": "Enabled"}])
        a, b = documents(self.files, NormalizationContext())
        self.assertNotEqual(a["process.entity_id"], b["process.entity_id"])
        self.assertEqual(a["memdfir.network"], 1)
        self.assertNotIn("memdfir.network", b)
        self.assertNotIn("memdfir.enabled", a)
        self.assertNotIn("memdfir.enabled", b)
        self.assertEqual(next(bulk_actions([a], "test"))["_id"], a["process.entity_id"])

    def test_same_host_and_pid_in_distinct_collections(self):
        ctx = NormalizationContext("case", "host")
        self.put("pslist", [{"PID": 4, "PPID": 0}])
        first = next(documents(self.files, ctx))
        self.assertEqual(first, next(documents(self.files, ctx)))
        self.put("handles", [{"PID": 4}])
        second = next(documents(self.files, ctx))
        self.assertNotEqual(first["process.entity_id"], second["process.entity_id"])
        self.assertNotIn("memdfir.handles", first)
        self.assertEqual(second["memdfir.handles"], 1)

    def test_large_capture(self):
        self.put("pslist", [{"PID": i, "PPID": int(i > 1)} for i in range(1, 10002)])
        self.put("handles", [{"PID": 1}] * 100001)
        rows = list(documents(self.files, NormalizationContext()))
        self.assertEqual(len(rows), 10001)
        self.assertEqual(rows[0]["memdfir.handles"], 100001)
        self.assertEqual(rows[-1]["memdfir.block"], 11)
        self.assertEqual(rows[-1]["process.parent.entity_id"], rows[0]["process.entity_id"])
        self.assertEqual(rows[-1]["memdfir.parent_state"], "linked")


    def test_replay_is_scoped_and_dry_run_never_writes(self):
        from unittest.mock import Mock
        from analyzer.connector.elk.connector import ELKConnector
        source = self.root / "image.vmem_pslist.json"
        source.write_text('[{"PID": 4, "PPID": 0}]', encoding="utf8")
        backend = Mock()
        connector = ELKConnector(backend, index_prefix="lab")
        args = {"output_dir": self.root, "input_dir": self.root, "sources": ["entities"]}
        plan = connector.ingest(**args, dry_run=True)
        self.assertEqual(plan["sources"]["entities"]["files"][0]["docs"], 1)
        backend.ingest_docs.assert_not_called()
        with self.assertRaises(ValueError):
            connector.ingest(**args, filter_stems=["pslist"])
        backend.ingest_docs.return_value = {"success": 1, "errors": []}
        self.assertEqual(connector.ingest(**args)["total_ok"], 1)
        self.assertEqual(backend.ingest_docs.call_args.args[1], "lab-entities")
