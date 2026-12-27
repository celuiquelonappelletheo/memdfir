import json
import unittest
from unittest.mock import Mock, patch

from analyzer.connector.base import ConnectorError
from analyzer.connector.elk.connector import ELKConnector
from analyzer.connector.elk.elastic import ElasticConnector
from analyzer.connector.elk.kibana.dashboards import DEFAULT_BUNDLE


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.elastic = ElasticConnector.__new__(ElasticConnector)
        self.elastic.client = Mock()
        self.elastic.index_prefix = "memory-dfir"
        self.cat = self.elastic.client.cat.indices
        self.cat.return_value = [{"index": name} for name in
                                 ("memory-dfir-network", "memory-dfir2-private", "memory-dfir-*")]
        self.connector = ELKConnector(self.elastic, {"url": "https://example.invalid"})
        self.kibana = Mock()
        self.connector._kibana_client = self.kibana
        self.kibana.list_data_views.return_value = [
            {"name": "memory-dfir-all", "id": "memory-dfir-all"},
            {"name": "memory-dfir-network", "id": "custom"},
        ]
        self.obj = json.loads(DEFAULT_BUNDLE.read_text("utf-8").splitlines()[0])
        self.kibana.find_saved_objects.return_value = [
            self.obj, dict(self.obj, id=self.obj["id"] + "-copy"),
        ]

    def test_invalid_prefixes(self):
        for prefix in ("*", "_all", "a,b", "a/b", "", "a b"):
            with self.subTest(prefix=prefix), self.assertRaises(ConnectorError):
                ElasticConnector(url="https://example.invalid", index_prefix=prefix)

    def test_failed_inventory_stops_cleanup(self):
        self.cat.side_effect = TimeoutError()
        with self.assertRaises(ConnectorError):
            self.connector.cleanup(dry_run=False)
        self.elastic.client.indices.delete.assert_not_called()

    def test_inventory_change_requires_new_confirmation(self):
        plan = self.connector.cleanup()
        self.cat.return_value.append({"index": "memory-dfir-new"})
        with self.assertRaises(ConnectorError):
            self.connector.cleanup(dry_run=False, approved=plan)
        self.elastic.client.indices.delete.assert_not_called()
        self.kibana.delete_data_view.assert_not_called()

    @patch("analyzer.connector.elk.connector.write_connector_report")
    def test_only_reviewed_resources_are_removed(self, report):
        plan = self.connector.cleanup()
        self.elastic.client.indices.delete.assert_not_called()
        self.connector.cleanup(dry_run=False, approved=plan)
        self.elastic.client.indices.delete.assert_called_once_with(
            index="memory-dfir-network", ignore_unavailable=True)
        self.kibana.delete_data_view.assert_called_once_with("memory-dfir-all")
        self.kibana.delete_saved_object.assert_called_once_with(self.obj["type"], self.obj["id"])

    def test_custom_prefix_leaves_shared_assets_alone(self):
        self.elastic.index_prefix = self.connector.index_prefix = "custom"
        plan = self.connector.cleanup()
        self.assertIsNone(plan["template_to_delete"])
        self.assertFalse(plan["objects_to_delete"])
        self.kibana.list_data_views.assert_not_called()
        self.elastic.client.indices.get_index_template.assert_not_called()
