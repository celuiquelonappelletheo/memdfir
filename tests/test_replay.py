import unittest

from analyzer.connector.elk.elastic import bulk_actions


class ReplayTests(unittest.TestCase):
    def ids(self, docs):
        return [action["_id"] for action in bulk_actions(docs, "test")]

    def test_replay_preserves_multiplicity_and_ignores_key_order(self):
        a = {"case.id": "A", "value": {"x": 1, "y": 2}}
        b = {"value": {"y": 2, "x": 1}, "case.id": "A"}
        first = self.ids([a, a, {"value": 3}])
        self.assertEqual(len(set(first)), 3)
        self.assertCountEqual(first, self.ids([{"value": 3}, b, b]))

    def test_identity_includes_case_host_and_dataset(self):
        base = {"case.id": "A", "host.id": "H", "event.dataset": "volatility.info"}
        variants = [base] + [{**base, key: "different"} for key in base]
        self.assertEqual(len({self.ids([doc])[0] for doc in variants}), 4)
