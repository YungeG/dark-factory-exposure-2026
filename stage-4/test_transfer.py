import json
import secrets
import zlib
import unittest
from email.message import Message
from unittest.mock import patch
from urllib.parse import urlsplit

from contract import Problem, ScanEdits, ScanReceipt, encode, frame_inventory, frame_metadata
from service import Service
from signing import Signer


class TransferTest(unittest.TestCase):
    def test_import_requires_the_plan_issued_for_its_history(self):
        source = Service(":memory:")
        destination = Service(":memory:")
        source.signer = Signer(secrets.token_bytes(32))
        destination.signer = Signer(secrets.token_bytes(32))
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
        foreign = source.export()
        unsigned = {k: v for k, v in foreign.items() if k != "proof"}
        damaged = dict(foreign, proof={**foreign["proof"], "signature": "00" * 64})
        for archive in (unsigned, foreign, damaged):
            with self.assertRaises(Problem) as rejection:
                post(destination, "/_test/import", archive)
            self.assertEqual((rejection.exception.status, rejection.exception.code), (422, "validation_failed"))
            self.assertEqual(destination.export(), before)


class ScanFrameTest(unittest.TestCase):
    def test_cached_entries_preserve_identity_order_and_validate_new_fragments(self):
        a = {"package": "p", "version": "1.0.0"}
        b = {"ecosystem": "wren", "package": "p", "version": "1.0.0+a"}
        def inventory(rows, previous=None, legacy=False):
            req = ["scanner", 'retry "packages":[x]', "scan", "d", {"day": 0, "packages": rows}, 200]
            entry, envelope, payload = frame_metadata(encode(req))
            self.assertEqual(entry[1], req[1])
            self.assertEqual(encode(entry), envelope)
            return frame_inventory(payload, legacy, previous)

        full, previous = inventory([a, b])
        self.assertEqual(list(full), [("plain", "p"), ("wren", "p")])
        edits, _ = inventory([a, {**b, "version": "1.0.0+b"}], previous)
        self.assertIsInstance(edits, ScanEdits)
        self.assertEqual(edits, {("wren", "p"): "1.0.0+b"})
        reordered, _ = inventory([b, a], previous)
        self.assertEqual(list(reordered), list(reversed(full)))
        for rows in ([a, {**a, "ecosystem": "plain"}], [a, {**b, "extra": True}],
                     [a, {**b, "version": "]"}], [{"package": "p", "version": 1}]):
            with self.subTest(rows=rows), self.assertRaises((Problem, ValueError)):
                inventory(rows, previous)
        with self.assertRaises(Problem):
            inventory([b], legacy=True)

    def test_scan_receipt_matches_full_response_after_edits_and_replacements(self):
        from fleet import Deployment

        d = Deployment("d", "t", 1, [6, 0])
        a, b = ("wren", "lib"), ("plain", "lib")
        receipt = ScanReceipt()
        for i, (edits, inventory, display) in enumerate((
            ({}, {a: "1.0.0", b: "2.0.0"}, {}),
            (ScanEdits({a: "1.0.0+build"}), {a: "1.0.0", b: "2.0.0"}, {a: "1.0.0+build"}),
            (ScanEdits(), {a: "1.0.0", b: "2.0.0"}, {a: "1.0.0+build"}),
            ({}, {b: "1.0.0", ("heron", "other"): "0.2"}, {}),
            ({}, {}, {}),
        )):
            d.packages, d.scan_text, d.wire_packages = inventory, display, None
            d.last_scan_day = i + 10**20
            d.criticality = 1 + i
            self.assertEqual(receipt.render(d, edits, False), encode({"deployment": d.record()}))


class ScanOrderTest(unittest.TestCase):
    def test_order_only_scan_and_incremental_change_keep_plan_order(self):
        from test_retries import call
        source, target = Service(":memory:"), Service(":memory:")
        self.addCleanup(source.db.close)
        self.addCleanup(target.db.close)
        reset = {"teams": [{"team_id": "t", "token": "team"}], "feed_token": "f",
                 "scanner_token": "s", "ops_token": "o", "deployments": [
                     {"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0]}]}
        # Issue this fixture under the original writer's schema and policy.
        from fleet import Fleet
        from service import STAGE3_FORMAT, route
        model = Fleet(reset, stage=3)
        frames = [zlib.compress(encode(["reset", reset, 3]))]
        def send(path, body, token, key):
            op, ident = route("POST", path)
            caller = model.tokens[token]
            status, result = model.mutate(op, ident, body, caller=caller)
            self.assertLess(status, 300)
            metadata = [caller, key, op, ident, body, status, 3]
            if op == "plan":
                metadata.append(2)
            data = encode(result)
            frames.append(zlib.compress(encode(metadata) + b"\n" + data))
            return data
        for name in ("a", "b"):
            for version in ("1.0.0", "1.0.1", "2.0.0"):
                send("/releases", {"package": name, "ecosystem": "wren", "version": version, "day": 0},
                     "f", name + version)
            send("/advisories", {"advisory_id": name, "package": name, "ecosystem": "wren", "day": 0,
                                 "severity": 90, "likelihood": 0, "ranges": [{"introduced": None, "fixed": "2.0.0"}]}, "f", name)
        for i, order in enumerate(("ab", "ba", "ba")):
            send("/deployments/d/scans", {"day": 0, "packages": [{"package": name, "ecosystem": "wren",
                 "version": "1.0.1" if i == 2 and name == "a" else "1.0.0"} for name in order]}, "s", str(i))
            if i:
                earlier = model.plan_upgrades(0, 2, revision=1)
                self.assertEqual([r["package"] for r in earlier], list("ab" if i == 1 else "ba"))
                current = model.plan_upgrades(0, 2, revision=2)
                self.assertEqual([r["package"] for r in current], list(order))
        body = {"day": 0, "slots": 2}
        result = send("/plans", body, "o", "p")
        self.assertEqual([r["package"] for r in json.loads(result)["plan"]["upgrades"]], ["b", "a"])
        # Revision one also issued plans after restoring its own incremental
        # projection. Its journal had no marker for that intervening restore.
        source.replace(frames, model, {})
        meta, _, payload = zlib.decompress(frames[-1]).partition(b"\n")
        old_meta = encode(json.loads(meta)[:-1])
        expected = json.loads(payload)
        for order in (["a", "b"], ["b", "a"]):
            rows = sorted(expected["plan"]["upgrades"], key=lambda row: order.index(row["package"]))
            plan = {"plan": {**body, "upgrades": rows}}
            frames[-1] = zlib.compress(old_meta + b"\n" + encode(plan))
            Service.rebuild(frames, verify=True)
        plan["plan"]["upgrades"] = rows[:1]
        frames[-1] = zlib.compress(old_meta + b"\n" + encode(plan))
        with self.assertRaises(Problem):
            Service.rebuild(frames, verify=True)

        document = source.export()
        document["format"] = STAGE3_FORMAT
        document.pop("proof", None)
        self.assertEqual(call(target, "POST", "/_test/import", encode(document))[0], 204)
        self.assertEqual(call(target, "POST", "/plans", encode(body), "o", "p"), (201, result))


if __name__ == "__main__":
    unittest.main()
