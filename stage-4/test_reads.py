import unittest
from email.message import Message
from urllib.parse import urlsplit

from contract import Problem, encode
from service import Service


class ReadBodyTest(unittest.TestCase):
    def setUp(self):
        self.service = Service(":memory:")
        self.addCleanup(self.service.db.close)
        reset = {"teams": [{"team_id": "t", "token": "owner"}, {"team_id": "u", "token": "other"}],
                 "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0]}],
                 "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}
        self.service.dispatch("POST", urlsplit("/_test/reset"), Message(), encode(reset))

        headers = Message()
        headers["Authorization"] = "Bearer feed"
        headers["Idempotency-Key"] = "publish"
        advisory = {"advisory_id": "a", "package": "p", "day": 0, "severity": 1, "likelihood": 0,
                    "ranges": [{"introduced": None, "fixed": None}]}
        self.service.dispatch("POST", urlsplit("/advisories"), headers, encode(advisory))

    def get(self, path, body, token):
        headers = Message()
        if token:
            headers["Authorization"] = "Bearer " + token
        return self.service.dispatch("GET", urlsplit(path), headers, body)

    def test_health_readiness(self):
        status, result = self.get("/health", b"", None)
        self.assertEqual(status, 200)
        self.assertEqual(result.get("status"), "ok")
        self.assertIs(result.get("ready"), True)

    def test_empty_body_and_strict_shape(self):
        for path in ("/summary", "/deployments/d", "/advisories/a", "/exposures", "/health", "/_test/export"):
            for valid in (b"", b"{}"):
                with self.subTest(path=path, valid=valid):
                    self.assertEqual(self.get(path, valid, "ops")[0], 200)
            for invalid in (b"{", b"[]", b"null", b'{"unexpected":1}'):
                with self.subTest(path=path, invalid=invalid), self.assertRaises(Problem) as ctx:
                    self.get(path, invalid, "ops")
                self.assertEqual((ctx.exception.status, ctx.exception.code), (422, "validation_failed"))

    def test_identity_role_and_visibility_precede_body(self):
        for path, token, status, code in (
            ("/summary", None, 401, "unauthenticated"),
            ("/summary", "owner", 403, "forbidden"),
            ("/deployments/missing", "ops", 404, "not_found"),
            ("/advisories/missing", "ops", 404, "not_found"),
            ("/deployments/d", "other", 404, "not_found"),
            ("/exposures?deployment_id=d", "other", 404, "not_found"),
        ):
            with self.subTest(path=path, token=token), self.assertRaises(Problem) as ctx:
                self.get(path, b"{", token)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (status, code))
