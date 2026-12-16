import unittest

from fleet import Fleet


class DependencyTest(unittest.TestCase):
    def test_closing_one_exposure_requires_simultaneous_incoming_and_outgoing_changes(self):
        f = Fleet({"teams": [{"team_id": "t", "token": "t"}], "ops_token": "o", "feed_token": "f",
                   "scanner_token": "s", "deployments": [{"deployment_id": did, "team_id": "t",
                    "criticality": 4, "windows": [0, 1]} for did in ("d1", "d2")]})

        def release(name, text, req=()):
            f.mutate("release", None, {"ecosystem": "heron", "package": name, "version": text, "day": 0,
                                      "requires": [{"package": p, "range": {"introduced": a, "fixed": b}}
                                                   for p, a, b in req]})

        release("lib", "1")
        release("lib", "1.1")
        release("lib", "2")
        for name in ("worker", "api"):
            release(name, "1", [("lib", None, "1.1")])
            release(name, "2", [("lib", "1.1", "2" if name == "worker" else None)])
        f.mutate("publish", None, {"ecosystem": "heron", "package": "lib", "day": 0, "advisory_id": "A",
                                  "severity": 100, "likelihood": 1000, "ranges": [{"introduced": None, "fixed": "1.1"}]})
        for did in f.deployments:
            f.mutate("scan", did, {"day": 0, "packages": [
                {"ecosystem": "heron", "package": n, "version": "1.0"} for n in ("api", "worker", "lib")]})
        self.assertEqual(f.mutate("plan", None, {"day": 0, "slots": 2})[1]["plan"]["upgrades"], [])
        rows = f.mutate("plan", None, {"day": 1, "slots": 3})[1]["plan"]["upgrades"]
        self.assertCountEqual([(r["deployment_id"], r["package"], r["version"]) for r in rows],
                              [(d, p, t) for d in f.deployments for p, t in (("api","2"),("worker","2"),("lib","1.1"))])
