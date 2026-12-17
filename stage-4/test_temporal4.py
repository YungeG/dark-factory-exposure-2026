import random
import unittest

from fleet import Fleet


class TemporalTest(unittest.TestCase):
    def test_late_scan_before_withdrawal_recovers_the_entire_historical_mask(self):
        fleet = Fleet({"teams": [{"team_id": "team", "token": "t"}],
                       "deployments": [{"deployment_id": "d", "team_id": "team", "criticality": 1,
                                        "windows": [0]}],
                       "ops_token": "o", "feed_token": "f", "scanner_token": "s"})
        package = {"package": "p", "version": "1.0.0"}
        fleet.mutate("release", None, {**package, "day": 0})
        for index in range(65):
            fleet.mutate("publish", None, {"package": "p", "advisory_id": f"a{index}", "day": 1,
                                           "severity": 1, "likelihood": 1,
                                           "ranges": [{"introduced": None, "fixed": None}]})
        fleet.mutate("scan", "d", {"day": 3, "packages": []})
        fleet.mutate("withdraw", "a64", {"day": 4})
        fleet.mutate("scan", "d", {"day": 2, "packages": [package]})
        self.assertEqual(fleet.summary(2)["open_exposures"], 65)
        self.assertEqual(fleet.summary(2, 2)["open_exposures"], 0)
        self.assertEqual(fleet.summary()["open_exposures"], 0)

    def test_acceptance_prefix_and_effective_order_match_direct_replay(self):
        fleet = Fleet({"teams": [{"team_id": "team", "token": "t"}],
                       "deployments": [{"deployment_id": "d", "team_id": "team", "criticality": 2,
                                        "windows": [0]}],
                       "ops_token": "o", "feed_token": "f", "scanner_token": "s"})
        version = {n: f"{n}.0.0" for n in (1, 2, 3)}
        versions = {v: n for n, v in version.items()}
        events = []

        def write(op, target, day, **fields):
            body = {"day": day, **fields}
            fleet.mutate(op, target, body, caller="ops")
            events.append((day, len(events), op, body))

        def scan(day, n):
            entries = [{"package": "p", "version": version[n]}] if n else []
            write("scan", "d", day, packages=entries)

        def ranges(fixed):
            return [{"introduced": None, "fixed": version[fixed]}]

        for v in version.values():
            write("release", None, 0, package="p", version=v)
        write("publish", None, 0, package="p", advisory_id="a", severity=95, likelihood=100,
              ranges=ranges(2))
        scan(0, 1)
        write("accept", None, 0, deployment_id="d", advisory_id="a", until=2)
        scan(1, 1)
        write("accept", None, 1, deployment_id="d", advisory_id="a", until=5)
        write("accept", None, 1, deployment_id="d", advisory_id="a", until=1)
        rng = random.Random(84721)
        for day in range(2, 26):
            write("change", "d", day, criticality=1 + day % 5)
            if day in (5, 9, 10, 16):
                write("amend", "a", day, ranges=ranges(3 if day % 2 else 2),
                      severity=45 if day % 2 else 95)
            if day == 10:
                scan(day, 3)
                scan(day, 1)
            if day == 15:
                write("exploit", "a", day, since=3)
            if day == 23:
                write("withdraw", "a", day)
            scan(rng.randint(max(0, day - 14), day), rng.randrange(4))
            scan(rng.randint(max(0, day - 14), day), rng.randrange(4))
            if day % 4 == 0:
                scan(day, 1)

        def direct(as_of, known):
            prefix = []
            for event in events:
                if known is not None and event[0] > known:
                    break
                prefix.append(event)
            flagged = any(kind == "exploit" and body["since"] <= as_of
                          for _, _, kind, body in prefix)
            opened = installed = last_scan = None
            limit = 0
            severity, criticality = 95, 2
            until = None
            for day, _, op, body in sorted(prefix):
                if day > as_of:
                    break
                if op in ("publish", "amend"):
                    limit = versions[body["ranges"][0]["fixed"]]
                    severity = body["severity"]
                elif op == "withdraw":
                    limit = 0
                elif op == "scan":
                    installed = versions[body["packages"][0]["version"]] if body["packages"] else None
                    last_scan = day
                elif op == "accept" and body["until"] >= as_of:
                    until = max(until or 0, body["until"])
                elif op == "change":
                    criticality = body["criticality"]
                if installed is not None and installed < limit:
                    if opened is None:
                        opened = day
                else:
                    opened = None
            if opened is None:
                return [], 0, last_scan
            fix_by = opened + (7 if severity == 95 else 90)
            overdue = until is None and as_of > fix_by
            risk = 0 if until is not None else severity * criticality * (10 if flagged else 1) * (5 if overdue else 1)
            return [(opened, version[installed], fix_by, until, overdue, flagged)], risk, last_scan

        for day in range(26):
            for known in [None, *range(day, 26)]:
                with self.subTest(day=day, known=known):
                    query = {"as_of": [str(day)]}
                    if known is not None:
                        query["known"] = [str(known)]
                    expected, risk, last_scan = direct(day, known)
                    fields = ("opened_day", "version", "fix_by", "accepted_until", "overdue", "exploited")
                    actual = [tuple(row[k] for k in fields)
                              for row in fleet.exposures("ops", query)["exposures"]]
                    self.assertEqual(actual, expected)
                    self.assertEqual(fleet.summary(day, known),
                                     {"day": day, "open_exposures": len(expected), "overdue": sum(r[4] for r in expected),
                                      "exploited_open": sum(r[5] for r in expected), "risk": risk})
                    if known is None:
                        self.assertEqual(fleet.deployments["d"].at(day).last_scan_day, last_scan)
