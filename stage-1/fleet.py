"""In-memory views of the committed journal. All access is under the service lock."""
import bisect
import re
from dataclasses import dataclass, field

from contract import ID, Problem, require, version_number
from planner import choose_upgrades


def bits(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


class Advisory:
    def __init__(self, body):
        self.id = body["advisory_id"]
        self.package = body["package"]
        self.severity = body["severity"]
        self.likelihood = body["likelihood"]
        self.exploited = None
        self.deadline = next(days for minimum, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                             if self.severity >= minimum)
        self.ranges = [(version_number(r["introduced"]) if r["introduced"] is not None else 0,
                        version_number(r["fixed"]) if r["fixed"] is not None else 10**27)
                       for r in body["ranges"]]
        self.record = {k: v for k, v in body.items() if k != "day"}
        self.record.update(published_day=body["day"], exploited_day=None)

    def affects(self, number):
        return any(lo <= number < hi for lo, hi in self.ranges)


@dataclass
class Package:
    revision: int = 0
    issues: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    numbers: dict = field(default_factory=dict)

    def release(self, version):
        self.revision += 1
        number = version_number(version)
        self.numbers[version] = number
        self.coverage[version] = sum(1 << i for i, a in enumerate(self.issues) if a.affects(number))

    def publish(self, advisory):
        self.revision += 1
        bit = 1 << len(self.issues)
        self.issues.append(advisory)
        for version, number in self.numbers.items():
            if advisory.affects(number):
                self.coverage[version] |= bit
        return bit


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)
    opened: dict = field(default_factory=dict)
    forecasts: dict = field(default_factory=dict)
    last_scan_day: int | None = None

    def record(self):
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": self.windows,
                "packages": [{"package": p, "version": self.packages[p]} for p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.active = {}
        self.tokens = {}
        self.deployments = {}
        self.packages = {}
        self.advisories = {}
        self.planned = set()
        self.summary_cache = None
        if reset is not None:
            self.active = {role: reset[role + "_token"] for role in ("feed", "scanner", "ops")}
            self.active.update(("team/" + t["team_id"], t["token"]) for t in reset["teams"])
            self.tokens = {t: caller for caller, t in self.active.items()}
            self.deployments = {d["deployment_id"]: Deployment(**d) for d in reset["deployments"]}

    def authorize(self, bearer, roles):
        caller = self.tokens.get(bearer)
        if caller is None:
            raise Problem(401, "unauthenticated")
        if caller.split("/", 1)[0] not in roles:
            raise Problem(403, "forbidden")
        return caller

    def deployment(self, caller, did):
        d = self.deployments.get(did)
        if d is None or (caller.startswith("team/") and caller[5:] != d.team_id):
            raise Problem(404, "not_found")
        return d

    def path_refusal(self, caller, op, ident):
        if op in ("deployment", "scan", "change"):
            try:
                self.deployment(caller, ident)
            except Problem as error:
                return error
        if op in ("advisory", "exploit") and ident not in self.advisories:
            return Problem(404, "not_found")
        return None

    def scan(self, d, b):
        installed = {entry["package"]: entry["version"] for entry in b["packages"]}
        for name, version in installed.items():
            if name not in self.packages or version not in self.packages[name].coverage:
                raise Problem(409, "unknown_release")
        for name in d.packages.keys() | installed.keys():
            old, new = d.packages.get(name), installed.get(name)
            if old == new:
                continue
            d.forecasts.pop(name, None)
            pkg = self.packages[name]
            before, after = pkg.coverage.get(old, 0), pkg.coverage.get(new, 0)
            for i in bits(before & ~after):
                del d.opened[pkg.issues[i].id]
            for i in bits(after & ~before):
                d.opened[pkg.issues[i].id] = b["day"]
        d.packages = installed
        d.last_scan_day = b["day"]

    def mutate(self, op, ident, b, recorded_plan=None):
        day = b["day"]
        if day < self.day:
            raise Problem(409, "stale_time")
        status = 200
        if op == "release":
            pkg = self.packages.setdefault(b["package"], Package())
            if b["version"] in pkg.coverage:
                raise Problem(409, "already_released")
            pkg.release(b["version"])
            status, result = 201, {"release": b}
        elif op == "publish":
            if b["advisory_id"] in self.advisories:
                raise Problem(409, "already_exists")
            a = Advisory(b)
            self.advisories[a.id] = a
            pkg = self.packages.setdefault(a.package, Package())
            bit = pkg.publish(a)
            for d in self.deployments.values():
                if pkg.coverage.get(d.packages.get(a.package), 0) & bit:
                    d.opened[a.id] = day
            status, result = 201, {"advisory": a.record}
        elif op == "exploit":
            a = self.advisories[ident]
            if a.exploited is not None:
                raise Problem(409, "already_exploited")
            a.exploited = day
            self.packages[a.package].revision += 1
            a.record["exploited_day"] = day
            result = {"advisory": a.record}
        elif op in ("scan", "change"):
            d = self.deployments[ident]
            if op == "scan":
                self.scan(d, b)
            else:
                d.criticality = b.get("criticality", d.criticality)
                d.windows = b.get("windows", d.windows)
            result = {"deployment": d.record()}
        elif op == "token":
            target = {"team_id": b["team_id"]} if "team_id" in b else {"role": b["role"]}
            caller = "team/" + b["team_id"] if "team_id" in b else b["role"]
            if caller not in self.active:
                raise Problem(404, "not_found")
            if b["token"] in self.tokens:
                raise Problem(409, "token_taken")
            self.tokens[self.active[caller]] = None
            self.active[caller] = b["token"]
            self.tokens[b["token"]] = caller
            result = {"token": {**target, "day": day}}
        elif op == "plan":
            if day in self.planned:
                raise Problem(409, "already_planned")
            result = recorded_plan
            if result is None:
                upgrades = choose_upgrades(self, day, b["slots"])
                result = {"plan": {"day": day, "slots": b["slots"], "upgrades": upgrades}}
            self.planned.add(day)
            status = 201
        else:
            raise ValueError("Unknown mutation")
        if day != self.day or op in ("publish", "exploit", "scan", "change"):
            self.summary_cache = None
        self.day = day
        return status, result

    def exposures(self, caller, q):
        if "deployment_id" in q:
            deployment = self.deployment(caller, q["deployment_id"][0])
            ids = [deployment.deployment_id]
        else:
            ids = sorted(self.deployments)
        require(all(len(values) == 1 for values in q.values()), "Duplicate query parameter")
        raw_limit = q.get("limit", ["100"])[0]
        require(re.fullmatch(r"[0-9]+", raw_limit), "Invalid limit")
        limit = int(raw_limit)
        require(1 <= limit <= 500, "Invalid limit")
        cursor_dep = cursor_adv = ""
        if "after" in q:
            parts = q["after"][0].split("/")
            require(len(parts) == 2 and all(ID.fullmatch(p) for p in parts), "Invalid cursor")
            cursor_dep, cursor_adv = parts
        results = []
        for did in ids[bisect.bisect_left(ids, cursor_dep):]:
            d = self.deployments[did]
            if caller.startswith("team/") and d.team_id != caller[5:]:
                continue
            issue_ids = sorted(d.opened)
            start = bisect.bisect_right(issue_ids, cursor_adv) if did == cursor_dep else 0
            for aid in issue_ids[start:]:
                if len(results) == limit:
                    return {"exposures": results, "has_more": True}
                a = self.advisories[aid]
                opened = d.opened[aid]
                fix_by = opened + a.deadline
                results.append({"deployment_id": did, "advisory_id": aid, "package": a.package,
                                "version": d.packages[a.package], "opened_day": opened,
                                "fix_by": fix_by, "exploited": a.exploited is not None,
                                "overdue": self.day > fix_by})
        return {"exposures": results, "has_more": False}

    def summary(self):
        if self.summary_cache is None:
            count = late = exploited = risk = 0
            for d in self.deployments.values():
                count += len(d.opened)
                for aid, opened in d.opened.items():
                    a = self.advisories[aid]
                    overdue = self.day > opened + a.deadline
                    flagged = a.exploited is not None
                    late += overdue
                    exploited += flagged
                    risk += d.criticality * a.severity * (10 if flagged else 1) * (5 if overdue else 1)
            self.summary_cache = {"day": self.day, "open_exposures": count, "overdue": late,
                                  "exploited_open": exploited, "risk": risk}
        return self.summary_cache
