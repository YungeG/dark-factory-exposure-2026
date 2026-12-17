import json
import unittest
import zlib

from contract import Problem, encode
from service import Service
from test_retries import call


class LateInventoryTransferTest(unittest.TestCase):
    def test_missing_advisory_retry_preserves_original_validation_context(self):
        source, target = Service(":memory:"), Service(":memory:")
        self.addCleanup(source.db.close)
        self.addCleanup(target.db.close)
        reset = {"teams": [], "deployments": [], "feed_token": "f", "ops_token": "o", "scanner_token": "s"}
        call(source, "POST", "/_test/reset", encode(reset))
        path = "/advisories/unknown/amendments"
        amendment = encode({"day": 1, "ranges": [{"introduced": "2!1.0rc1", "fixed": None}]})
        first = call(source, "POST", path, amendment, "f", "missing")
        self.assertEqual(first[0], 404)
        published = {"advisory_id": "unknown", "day": 5, "package": "p", "severity": 90, "likelihood": 50,
                     "ranges": [{"introduced": None, "fixed": None}], "ecosystem": "plain"}
        self.assertEqual(call(source, "POST", "/advisories", encode(published), "f", "new")[0], 201)
        target.restore(source.export())
        for svc in (source, target):
            self.assertEqual(call(svc, "POST", path, amendment, "f", "missing"), first)
            self.assertEqual(call(svc, "POST", path, amendment, "f", "fresh")[0], 422)

    def test_superseded_and_latest_late_scans_replay_across_every_split(self):
        source = Service(":memory:")
        self.addCleanup(source.db.close)
        reset = {"teams": [{"team_id": "t", "token": "team"}],
                 "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0]}],
                 "feed_token": "f", "ops_token": "o", "scanner_token": "s"}
        call(source, "POST", "/_test/reset", encode(reset))
        for name in ("a", "b"):
            for version in ("1.0.0", "2.0.0"):
                body = {"package": name, "version": version, "day": 0}
                self.assertEqual(call(source, "POST", "/releases", encode(body), "f", name + version)[0], 201)

        def scan(key, day, a, b, latest):
            rows = [{"package": name, "version": version} for name, version in (("a", a), ("b", b))]
            outcome = call(source, "POST", "/deployments/d/scans", encode({"packages": rows, "day": day}), "s", key)
            self.assertEqual(outcome[0], 200)
            self.assertEqual(json.loads(outcome[1])["deployment"]["last_scan_day"], latest)
            return outcome[1]

        scan("initial", 0, "1.0.0", "1.0.0", 0)
        call(source, "POST", "/deployments/d/changes", encode({"day": 10, "criticality": 2}), "o", "change")
        scan("latest-late", 8, "1.0.0", "2.0.0", 8)
        receipt = scan("superseded", 1, "2.0.0", "2.0.0", 8)
        self.assertEqual([p["version"] for p in json.loads(receipt)["deployment"]["packages"]], ["1.0.0", "2.0.0"])
        scan("after-late", 12, "2.0.0", "2.0.0", 12)
        frames = [frame for frame, in source.db.execute("SELECT entry FROM events ORDER BY seq")]
        for split in range(len(frames)):
            with self.subTest(split=split):
                Service.rebuild(frames[:split], True, history=False)
                restored, _ = Service.rebuild(frames, True, prefix_length=split)
                for day in (0, 1, 7, 8, 10, 12):
                    self.assertEqual(restored.deployments["d"].at(day).record(),
                                     source.fleet.deployments["d"].at(day).record())

        # A forged late scan receipt must fail even when its reported inventory
        # is itself perfectly valid. The response describes the live deployment.
        metadata, _, outcome = zlib.decompress(frames[-2]).partition(b"\n")
        changed = json.loads(outcome)
        changed["deployment"]["packages"][0]["version"] = "2.0.0"
        frames[-2] = zlib.compress(metadata + b"\n" + encode(changed))
        with self.assertRaises(Problem):
            Service.rebuild(frames, True)


if __name__ == "__main__":
    unittest.main()
