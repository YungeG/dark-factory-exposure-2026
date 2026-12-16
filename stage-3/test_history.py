import unittest

from fleet import Fleet


class HistoryTest(unittest.TestCase):
    def test_day_end_uses_prior_inventory_intervals_edges_and_weights(self):
        f = Fleet({"teams": [{"team_id": "t", "token": "t"}], "ops_token": "o", "feed_token": "f",
                   "scanner_token": "s", "deployments": [{"deployment_id": "d", "team_id": "t",
                                                          "criticality": 2, "windows": [2]}]})
        lib = {"package": "lib", "version": "1", "ecosystem": "heron"}
        root = dict(lib, package="root")
        f.mutate("release", None, {**lib, "day": 1})
        f.mutate("release", None, {**root, "day": 2, "requires": [
            {"package": "lib", "range": {"introduced": "3", "fixed": None}}]})
        f.mutate("scan", "d", {"day": 2, "packages": [root, {**lib, "version": "1.0"}]})
        f.mutate("publish", None, {"ecosystem": "heron", "package": "lib", "day": 2, "advisory_id": "A",
                                   "severity": 90, "likelihood": 4, "ranges": [{"introduced": None, "fixed": None}]})
        f.mutate("exploit", "A", {"day": 12})
        f.mutate("change", "d", {"day": 12, "criticality": 5})
        f.mutate("scan", "d", {"day": 12, "packages": [lib]})
        f.mutate("scan", "d", {"day": 14, "packages": []})
        old, = f.exposures("ops", {"as_of": ["10"]})["exposures"]
        self.assertEqual((old["via"], old["version"], old["exploited"], old["overdue"], old["fix_by"]),
                         (["root"], "1.0", False, True, 9))
        self.assertEqual(f.summary(10)["risk"], 900)
        recent, = f.exposures("ops", {"as_of": ["12"]})["exposures"]
        self.assertEqual((recent["via"], recent["version"], recent["opened_day"]), (["lib"], "1", 2))
        self.assertEqual(f.summary(12)["risk"], 22500)
        self.assertEqual(f.summary()["risk"], 0)
        self.assertIsNone(f.deployments["d"].at(1).last_scan_day)
