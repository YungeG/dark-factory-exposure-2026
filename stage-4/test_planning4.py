import unittest

from fleet import Fleet


class AcceptedPlanningTest(unittest.TestCase):
    def fleet(self, deployments=("d",)):
        return Fleet({"teams": [{"team_id": "t", "token": "t"}], "ops_token": "o",
                      "feed_token": "f", "scanner_token": "s", "deployments": [
                          {"deployment_id": did, "team_id": "t", "criticality": 1,
                           "windows": list(range(7))} for did in deployments]}, stage=4)

    def publish(self, fleet, aid, package, lower, upper, severity):
        fleet.mutate("publish", None, {"day": 0, "advisory_id": aid, "package": package,
                                      "ranges": [{"introduced": lower, "fixed": upper}],
                                      "severity": severity, "likelihood": 0})

    def accept(self, fleet, aid, day, end):
        fleet.mutate("accept", None, {"day": day, "until": end, "deployment_id": "d",
                                    "advisory_id": aid}, caller="ops")

    def test_future_unaccepted_days_determine_target(self):
        for end, target in [(1, "3.0.0"), (100, "2.0.0")]:
            with self.subTest(end=end):
                fleet = self.fleet()
                for version in ("1.0.0", "2.0.0", "3.0.0"):
                    fleet.mutate("release", None, {"day": 0, "package": "lib", "version": version})
                self.publish(fleet, "required", "lib", None, "2.0.0", 20)
                self.publish(fleet, "accepted", "lib", None, "3.0.0", 100)
                self.publish(fleet, "new", "lib", "3.0.0", None, 5)
                fleet.mutate("scan", "d", {"day": 0, "packages": [{"package": "lib", "version": "1.0.0"}]})
                self.accept(fleet, "accepted", 1, end)
                rows = fleet.mutate("plan", None, {"day": 1, "slots": 1})[1]["plan"]["upgrades"]
                self.assertEqual([row["version"] for row in rows], [target])

    def test_an_accepted_closure_can_share_an_already_purchased_slot(self):
        fleet = self.fleet(("d", "other"))
        for version in ("1", "2"):
            fleet.mutate("release", None, {"day": 0, "ecosystem": "heron", "package": "lib", "version": version})
        fleet.mutate("publish", None, {"day": 0, "ecosystem": "heron", "package": "lib",
                                      "advisory_id": "A", "severity": 75, "likelihood": 10,
                                      "ranges": [{"introduced": None, "fixed": "2"}]})
        for did in fleet.deployments:
            fleet.mutate("scan", did, {"day": 0, "packages": [{"ecosystem": "heron", "package": "lib",
                                                               "version": "1"}]})
        self.accept(fleet, "A", 0, 1)
        rows = fleet.mutate("plan", None, {"day": 1, "slots": 1})[1]["plan"]["upgrades"]
        self.assertCountEqual([(r["deployment_id"], r["version"]) for r in rows], [("d", "2"), ("other", "2")])

    def test_accepted_bundle_is_optional_until_expiry(self):
        fleet = self.fleet()
        for package in ("lib", "app"):
            for version in ("1.0.0", "2.0.0"):
                body = {"day": 0, "package": package, "version": version}
                if package == "app":
                    span = {"introduced": None, "fixed": "2.0.0"} if version == "1.0.0" else {
                        "introduced": "2.0.0", "fixed": None}
                    body["requires"] = [{"package": "lib", "range": span}]
                fleet.mutate("release", None, body)
        self.publish(fleet, "lib-risk", "lib", None, "2.0.0", 80)
        self.publish(fleet, "app-risk", "app", None, "2.0.0", 50)
        fleet.mutate("scan", "d", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("app", "lib")]})
        self.accept(fleet, "app-risk", 0, 20)
        self.accept(fleet, "lib-risk", 0, 2)
        for day in (0, 2):
            self.assertEqual(fleet.mutate("plan", None, {"day": day, "slots": 2})[1]["plan"]["upgrades"], [])
        planned = fleet.mutate("plan", None, {"day": 3, "slots": 2})[1]["plan"]["upgrades"]
        self.assertCountEqual([(r["package"], r["version"]) for r in planned], [("lib", "2.0.0"), ("app", "2.0.0")])
        self.assertEqual(set(fleet.deployments["d"].opened), {"app-risk", "lib-risk"})


if __name__ == "__main__":
    unittest.main()
