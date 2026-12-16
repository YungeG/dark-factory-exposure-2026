import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from urllib.parse import urlsplit

from contract import Problem, encode
from service import Service


def call(service, method, path, body=b"", token=None, key=None):
    headers = Message()
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    try:
        status, response = service.dispatch(method, urlsplit(path), headers, body)
        return status, response if isinstance(response, bytes) else encode(response)
    except Problem as e:
        return e.status, encode(e.body)


class PathRefusalTest(unittest.TestCase):
    def test_first_missing_path_response_survives_publication_restart_and_import(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fleet.sqlite3"
            original = Service(path)
            reset = {"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
            call(original, "POST", "/_test/reset", encode(reset))
            target = "/advisories/a/exploited"
            flag = encode({"day": 2})
            first = call(original, "POST", target, flag, "f", "flag")
            self.assertEqual((first[0], json.loads(first[1])["error"]["code"]), (404, "not_found"))
            # A missing path still wins over invalid bodies, absent keys, and already-bound keys.
            for body, key in [(b"{", "bad"), (flag, None), (encode({"day": 5}), "flag")]:
                self.assertEqual(call(original, "POST", target, body, "f", key), first)
            self.assertEqual(original.fleet.day, 0)
            advisory = {"advisory_id": "a", "package": "lib", "severity": 9, "likelihood": 7,
                        "day": 2, "ranges": [{"introduced": None, "fixed": None}]}
            self.assertEqual(call(original, "POST", "/advisories", encode(advisory), "f", "publish")[0], 201)
            document = original.export()

            def check_replay(service):
                self.assertEqual(call(service, "POST", target, flag, "f", "flag"), first)
                self.assertEqual(call(service, "POST", target, encode({"day": 3}), "f", "flag")[0], 409)
                status, detail = call(service, "GET", "/advisories/a", token="o")
                self.assertEqual(status, 200)
                self.assertIsNone(json.loads(detail)["advisory"]["exploited_day"])
                self.assertEqual(service.export(), document)

            try:
                check_replay(original)
            finally:
                original.db.close()
            restored = Service(path)
            self.addCleanup(restored.db.close)
            check_replay(restored)
            imported = Service(":memory:")
            self.addCleanup(imported.db.close)
            self.assertEqual(call(imported, "POST", "/_test/import", encode(document))[0], 204)
            check_replay(imported)


if __name__ == "__main__":
    unittest.main()
