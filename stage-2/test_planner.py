import unittest
from random import Random

from fleet import Fleet
from planner import choose_upgrades


class PlanTest(unittest.TestCase):
    def test_random_targets_minimize_legally_reachable_loss(self):
        # An independently enumerated cost catches mistakes in range union and SLA retention.
        for seed in range(40):
            rng = Random(seed)
            day = 15
            f = Fleet({"feed_token": "f", "scanner_token": "s", "ops_token": "o",
                       "teams": [{"team_id": "t", "token": "t"}],
                       "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 2,
                                        "windows": [1]}]})
            versions = [f"0.{i}.0" for i in range(20)]
            for v in versions:
                f.mutate("release", None, {"package": "lib", "day": 0, "version": v})
            installed = rng.choice(versions[:-1])
            d = f.deployments["d"]
            f.mutate("scan", "d", {"day": 0, "packages": [{"package": "lib", "version": installed}]})
            for index in range(10):
                ranges = []
                for _ in range(2):
                    lo, hi = sorted(rng.sample(range(len(versions) + 1), 2))
                    ranges.append({"introduced": versions[lo], "fixed": versions[hi] if hi < 20 else None})
                f.mutate("publish", None, {"day": index, "advisory_id": str(index), "package": "lib",
                                           "ranges": ranges, "severity": rng.randrange(85, 101),
                                           "likelihood": rng.randrange(1001)})
            upgrades = choose_upgrades(f, day, 1)
            pkg = f.packages["plain", "lib"]
            candidates = []
            for target in versions[versions.index(installed) + 1:]:
                affected = [a for a in pkg.issues if a.affects(pkg.numbers[target])]
                if not set(d.opened).difference(a.id for a in affected):
                    continue
                cost = 0
                for a in affected:
                    fix_by = d.opened.get(a.id, day) + (7 if a.severity >= 90 else 30)
                    cost += sum(a.severity * (1000 + 9 * a.likelihood) * (5 if t > fix_by else 1)
                                for t in range(day, day + 9))
                candidates.append((cost, -versions.index(target), target))
            if candidates:
                self.assertEqual(upgrades, [{"deployment_id": "d", "ecosystem": "plain", "package": "lib",
                                             "version": min(candidates)[2]}], seed)
            elif upgrades:
                self.assertGreater(versions.index(upgrades[0]["version"]), versions.index(installed))


if __name__ == "__main__":
    unittest.main()
