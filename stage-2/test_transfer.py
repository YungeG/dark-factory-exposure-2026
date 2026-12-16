import unittest
from email.message import Message
from unittest.mock import patch
from urllib.parse import urlsplit

from contract import Problem, encode
from service import Service


class TransferTest(unittest.TestCase):
    def test_import_requires_the_plan_issued_for_its_history(self):
        source = Service(":memory:")
        destination = Service(":memory:")
        self.addCleanup(source.db.close)
        self.addCleanup(destination.db.close)

        def post(service, path, body, token="", key=""):
            headers = Message()
            headers["Authorization"] = "Bearer " + token
            headers["Idempotency-Key"] = key
            return service.dispatch("POST", urlsplit(path), headers, encode(body))

        reset = {"teams": [{"team_id": "t", "token": "team"}],
                 "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 2, "windows": [0]}],
                 "feed_token": "f", "ops_token": "o", "scanner_token": "s"}
        post(source, "/_test/reset", reset)
        for major in range(3):
            post(source, "/releases", {"package": "lib", "version": f"{major}.0.0", "day": 0}, "f", str(major))
        post(source, "/deployments/d/scans", {"packages": [{"package": "lib", "version": "0.0.0"}],
                                               "day": 0}, "s", "scan")
        post(source, "/advisories", {"advisory_id": "a", "package": "lib", "severity": 90, "likelihood": 0,
                                     "ranges": [{"introduced": None, "fixed": "1.0.0"}], "day": 0}, "f", "adv")
        # Both upgrades close the exposure. An alternate policy breaks the tie differently.
        with patch("fleet.choose_upgrades", return_value=[{"deployment_id": "d", "ecosystem": "plain", "package": "lib",
                                                            "version": "1.0.0"}]):
            post(source, "/plans", {"slots": 1, "day": 0}, "o", "plan")
        post(destination, "/_test/reset", dict(reset, ops_token="other-ops"))
        before = destination.export()
        with self.assertRaises(Problem) as rejection:
            post(destination, "/_test/import", source.export())
        self.assertEqual((rejection.exception.status, rejection.exception.code), (422, "validation_failed"))
        self.assertEqual(destination.export(), before)


if __name__ == "__main__":
    unittest.main()
