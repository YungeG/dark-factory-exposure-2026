"""In-memory views of the committed journal. All access is under the service lock."""
import bisect
import re
from dataclasses import dataclass, field
from operator import lshift

from contract import ID, Problem, ScanEdits, bounds, require
from versions import ECOSYSTEMS, version_key
from planner import choose_upgrades, legacy_upgrades
from dependencies import dependent_upgrades, root_paths


def bits(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


class Advisory:
    def __init__(self, body, name):
        self.id = body["advisory_id"]
        self.package = name
        eco = body.get("ecosystem", "plain")
        self.severity = body["severity"]
        self.likelihood = body["likelihood"]
        self.exploited = None
        self.deadline = next(days for minimum, days in ((90, 7), (70, 30), (40, 90), (0, 180))
                             if self.severity >= minimum)
        self.ranges = [(version_key(eco, r["introduced"]) if r["introduced"] is not None else None,
                        version_key(eco, r["fixed"]) if r["fixed"] is not None else None)
                       for r in body["ranges"]]
        self.record = {k: v for k, v in body.items() if k != "day"}
        self.record.update(published_day=body["day"], exploited_day=None)

    def affects(self, number):
        return any((lo is None or lo <= number) and (hi is None or number < hi) for lo, hi in self.ranges)


@dataclass
class Package:
    ecosystem: str = "plain"
    releases: dict = field(default_factory=dict)
    yanked: set = field(default_factory=set)
    catalog: object = None
    revision: int = 0
    issues: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    numbers: dict = field(default_factory=dict)

    requirements: dict = field(default_factory=dict)

    def release(self, version):
        self.revision += 1
        number = version_key(self.ecosystem, version)
        self.releases[number] = version
        self.numbers[version] = number
        self.coverage[version] = sum(1 << i for i, a in enumerate(self.issues) if a.affects(number))

    def spelling(self, version):
        if version in self.numbers:
            return version
        return self.releases.get(version_key(self.ecosystem, version))

    def publish(self, advisory):
        self.revision += 1
        # len() is a native index in the compiled module. Use Python integer
        # shifting for every advisory, including positions above a machine word.
        bit = lshift(1, len(self.issues))
        self.issues.append(advisory)
        for version, number in self.numbers.items():
            if advisory.affects(number):
                self.coverage[version] |= bit
        return bit


@dataclass
class DeploymentState:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list
    packages: dict = field(default_factory=dict)
    opened: dict = field(default_factory=dict)
    last_scan_day: int | None = None
    scan_text: dict = field(default_factory=dict)
    wire_packages: list | None = None
    roots: dict | None = None

    def record(self, legacy=False):
        if self.wire_packages is not None:
            inventory = self.wire_packages
        elif legacy:
            inventory = [{"package": p, "version": self.packages[p]} for p in sorted(self.packages)]
        else:
            inventory = [{"ecosystem": p[0], "package": p[1], "version": self.scan_text.get(p, self.packages[p])}
                         for p in sorted(self.packages)]
        self.wire_packages = inventory
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": self.windows,
                "packages": inventory,
                "last_scan_day": self.last_scan_day}


@dataclass
class Deployment(DeploymentState):
    forecasts: dict = field(default_factory=dict)
    changed_offers: set | None = None
    graph_layout: object = None
    freezes: list = field(default_factory=list)
    history: list = field(default_factory=list)
    since: int = 0
    shared_opened: bool = False
    first_equal_inventory: dict | None = None
    restored_order: tuple | None = None
    order_changed_at: int = 0

    def checkpoint(self, day):
        if self.since < day:
            # Inventory and display spellings are replaced as a unit. Share exposure
            # intervals with the historical view until a write needs to change them.
            state = DeploymentState(self.deployment_id, self.team_id, self.criticality,
                                    self.windows, self.packages, self.opened, self.last_scan_day,
                                    self.scan_text)
            self.history.append((self.since, state))
            self.since = day
            self.shared_opened = True

    def edit_intervals(self):
        if self.shared_opened:
            self.opened = self.opened.copy()
            self.shared_opened = False

    def at(self, day):
        if day >= self.since:
            return self
        index = bisect.bisect_right(self.history, day, key=lambda item: item[0]) - 1
        return self.history[index][1]

    def freeze(self, start, end):
        merged = []
        for left, right in sorted([*self.freezes, (start, end)]):
            if merged and left <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], right))
            else:
                merged.append((left, right))
        self.freezes = merged

    def frozen_until(self, day):
        index = bisect.bisect_right(self.freezes, day, key=lambda interval: interval[0]) - 1
        if index >= 0 and day <= self.freezes[index][1]:
            return self.freezes[index][1]
        return None

class Fleet:
    def __init__(self, reset=None, legacy=False, stage=3):
        self.legacy = legacy
        self.stage = 1 if legacy else stage
        self.history_floor = 0
        self.track_history = self.stage == 3
        self.projection_only = False
        self.separate_scan_receipts = False
        self.replay_sequence = None
        self.past_summaries = {}
        self.has_dependencies = False
        self.disjoint_allocation = None
        self.dependency_catalog = None
        self.day = 0
        self.active = {}
        self.tokens = {}
        self.deployments = {}
        self.packages = {}
        self.advisories = {}
        self.planned = set()
        self.plan_slots = []
        self.summary_cache = None
        if reset is not None:
            self.active = {role: reset[role + "_token"] for role in ("feed", "scanner", "ops")}
            self.active.update(("team/" + t["team_id"], t["token"]) for t in reset["teams"])
            self.tokens = {t: caller for caller, t in self.active.items()}
            self.deployments = {d["deployment_id"]: Deployment(**d) for d in reset["deployments"]}

    def promote(self, stage=3):
        # V1 events use their original name keys, serialization and deterministic policy.
        # Convert the current view once at the version boundary; journal bytes stay intact.
        if self.legacy:
            self.packages = {("plain", name): pkg for name, pkg in self.packages.items()}
            for a in self.advisories.values():
                a.package = ("plain", a.package)
                a.record["ecosystem"] = "plain"
            for d in self.deployments.values():
                d.packages = {("plain", name): v for name, v in d.packages.items()}
                if d.first_equal_inventory is not None:
                    d.first_equal_inventory = {("plain", n): v for n, v in d.first_equal_inventory.items()}
                if d.restored_order is not None:
                    d.restored_order = tuple(("plain", n) for n in d.restored_order)
                d.forecasts.clear()
                d.wire_packages = None
            self.legacy = False
        if self.stage < 3 and stage == 3:
            self.history_floor = self.day
            for d in self.deployments.values():
                d.since = self.day
        self.stage = stage
        self.track_history = stage == 3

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

    def scan(self, d, b, installed):
        changes = isinstance(installed, ScanEdits)
        if changes and not installed:
            if self.track_history:
                d.checkpoint(b["day"])
            d.last_scan_day = b["day"]
            return
        if installed is None:
            installed = {(v["package"] if self.legacy else (v.get("ecosystem", "plain"), v["package"])): v["version"]
                         for v in b["packages"]}
        edits = installed
        if changes:
            installed = d.packages.copy()
            display = d.scan_text.copy()
        else:
            display = {}
        for name, text in edits.items():
            pkg = self.packages.get(name)
            if pkg is None:
                raise Problem(409, "unknown_release")
            if text not in pkg.coverage:
                released = pkg.spelling(text)
                if released is None:
                    raise Problem(409, "unknown_release")
                installed[name] = released
                display[name] = text
            elif changes:
                installed[name] = text
                display.pop(name, None)
        if self.track_history:
            d.checkpoint(b["day"])
        if installed == d.packages and display == d.scan_text:
            # Stage 2 grouped plans use scan discovery order even though reads
            # sort the inventory. Preserve an order-only replacement as well.
            if d.first_equal_inventory is None:
                d.first_equal_inventory = d.packages
            d.packages = installed
            d.last_scan_day = b["day"]
            return
        if self.replay_sequence is not None:
            d.order_changed_at = self.replay_sequence
            if not changes:
                # A full replacement with changed contents set both old orders.
                d.restored_order = None
            elif d.restored_order is None and d.first_equal_inventory is not None:
                # The first native import applied same-position edits to its
                # existing dictionary. Its live endpoint replaced the dictionary.
                restored = tuple(d.first_equal_inventory)
                if restored != tuple(installed):
                    d.restored_order = restored
        d.first_equal_inventory = None
        if not changes and d.graph_layout is not None and installed.keys() != d.packages.keys():
            d.graph_layout = None
        d.wire_packages = None
        d.roots = None
        for name in (edits if changes else d.packages.keys() | installed.keys()):
            old, new = d.packages.get(name), installed.get(name)
            if old == new:
                continue
            d.forecasts.pop(name, None)
            if d.changed_offers is not None:
                d.changed_offers.add(name)
            pkg = self.packages[name]
            before, after = pkg.coverage.get(old, 0), pkg.coverage.get(new, 0)
            if before != after:
                d.edit_intervals()
            for i in bits(before & ~after):
                del d.opened[pkg.issues[i].id]
            for i in bits(after & ~before):
                d.opened[pkg.issues[i].id] = b["day"]
        d.packages = installed
        d.scan_text = display
        d.last_scan_day = b["day"]

    def plan_upgrades(self, day, slots, revision, restored_through=0):
        if self.legacy:
            return legacy_upgrades(self, day, slots)
        # The first native Stage 3 policy kept the first scan's discovery order
        # across equal inventories. A version or display-spelling change
        # replaced that order with the one in the new scan.
        restore = []
        if self.stage == 3 and revision == 1:
            for d in self.deployments.values():
                order = d.first_equal_inventory
                if d.restored_order is not None and d.order_changed_at <= restored_through:
                    order = {name: d.packages[name] for name in d.restored_order}
                if order is not None:
                    restore.append((d, d.packages))
                    d.packages = order
        try:
            if self.has_dependencies:
                return dependent_upgrades(self, day, slots, revision=revision)
            return choose_upgrades(self, day, slots)
        finally:
            for d, latest in restore:
                d.packages = latest

    def mutate(self, op, ident, b, recorded_plan=None, caller=None, inventory=None, plan_revision=2):
        day = b["day"]
        if day < self.day:
            raise Problem(409, "stale_time")
        status = 200
        if op in ("release", "publish", "yank"):
            eco = b.get("ecosystem", "plain")
            name = b["package"] if self.legacy else (eco, b["package"])
        if op == "release":
            pkg = self.packages.setdefault(name, Package(eco))
            if pkg.spelling(b["version"]) is not None:
                raise Problem(409, "already_released")
            pkg.release(b["version"])
            release = b if self.legacy else {**b, "ecosystem": eco}
            if self.stage == 3:
                reqs = b.get("requires", [])
                release["requires"] = reqs
                if reqs:
                    pkg.requirements[b["version"]] = {(eco, r["package"]): bounds(eco, r["range"]) for r in reqs}
                    self.has_dependencies = True
            status, result = 201, {"release": release}
        elif op == "yank":
            pkg = self.packages.get(name)
            released = pkg.spelling(b["version"]) if pkg is not None else None
            if released is None:
                raise Problem(409, "unknown_release")
            if released in pkg.yanked:
                raise Problem(409, "already_yanked")
            pkg.yanked.add(released)
            pkg.revision += 1
            result = {"yank": {**b, "ecosystem": eco, "version": released}}
        elif op == "freeze":
            d = self.deployment(caller, b["deployment_id"])
            d.freeze(b["from"], b["until"])
            status, result = 201, {"freeze": b}
        elif op == "publish":
            if b["advisory_id"] in self.advisories:
                raise Problem(409, "already_exists")
            a = Advisory(b, name)
            if not self.legacy:
                a.record["ecosystem"] = eco
            self.advisories[a.id] = a
            pkg = self.packages.setdefault(a.package, Package(eco))
            bit = pkg.publish(a)
            for d in self.deployments.values():
                if pkg.coverage.get(d.packages.get(a.package), 0) & bit:
                    if self.track_history:
                        d.checkpoint(day)
                        d.edit_intervals()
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
                self.scan(d, b, inventory)
            else:
                if self.track_history:
                    d.checkpoint(day)
                d.criticality = b.get("criticality", d.criticality)
                d.windows = b.get("windows", d.windows)
            if self.projection_only or (op == "scan" and self.separate_scan_receipts):
                result = None
            else:
                result = {"deployment": d.record(self.legacy)}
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
                upgrades = self.plan_upgrades(day, b["slots"], plan_revision)
                result = {"plan": {"day": day, "slots": b["slots"], "upgrades": upgrades}}
            self.planned.add(day)
            self.plan_slots.append(b["slots"])
            status = 201
        else:
            raise ValueError("Unknown mutation")
        if day != self.day or op in ("publish", "exploit", "scan", "change"):
            self.summary_cache = None
        if op in ("release", "publish", "yank", "exploit"):
            self.disjoint_allocation = None
        if op in ("release", "publish", "yank"):
            self.dependency_catalog = None
        self.day = day
        return status, result

    def read_day(self, q):
        if "as_of" not in q:
            return self.day
        value = q["as_of"]
        require(len(value) == 1 and re.fullmatch(r"[0-9]+", value[0]), "Invalid as_of")
        day = int(value[0])
        require(self.history_floor <= day <= self.day, "Invalid as_of")
        return day

    def exposures(self, caller, q):
        if "deployment_id" in q:
            deployment = self.deployment(caller, q["deployment_id"][0])
            ids = [deployment.deployment_id]
        else:
            ids = sorted(self.deployments)
        require(all(len(values) == 1 for key, values in q.items() if key != "as_of"), "Duplicate query parameter")
        selected = q.get("ecosystem", [None])[0]
        require(selected is None or selected in ECOSYSTEMS, "Invalid ecosystem")
        raw_limit = q.get("limit", ["100"])[0]
        require(re.fullmatch(r"[0-9]+", raw_limit), "Invalid limit")
        limit = int(raw_limit)
        require(1 <= limit <= 500, "Invalid limit")
        cursor_dep = cursor_adv = ""
        if "after" in q:
            parts = q["after"][0].split("/")
            require(len(parts) == 2 and all(ID.fullmatch(p) for p in parts), "Invalid cursor")
            cursor_dep, cursor_adv = parts
        day = self.read_day(q)
        results = []
        for did in ids[bisect.bisect_left(ids, cursor_dep):]:
            d = self.deployments[did]
            if caller.startswith("team/") and d.team_id != caller[5:]:
                continue
            d = d.at(day)
            issue_ids = sorted(d.opened)
            start = bisect.bisect_right(issue_ids, cursor_adv) if did == cursor_dep else 0
            for aid in issue_ids[start:]:
                a = self.advisories[aid]
                eco, name = a.package
                if selected is not None and selected != eco:
                    continue
                if len(results) == limit:
                    return {"exposures": results, "has_more": True}
                opened = d.opened[aid]
                fix_by = opened + a.deadline
                if d.roots is None:
                    d.roots = root_paths(d.packages, self.packages)
                results.append({"deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": name,
                                "version": d.scan_text.get(a.package, d.packages[a.package]), "opened_day": opened,
                                "via": d.roots[a.package], "fix_by": fix_by,
                                "exploited": a.exploited is not None and a.exploited <= day,
                                "overdue": day > fix_by})
        return {"exposures": results, "has_more": False}

    def summary(self, day=None):
        if day is None:
            day = self.day
        cached = self.summary_cache if day == self.day else self.past_summaries.get(day)
        if cached is not None:
            return cached
        count = late = exploited = risk = 0
        for live in self.deployments.values():
            d = live.at(day)
            count += len(d.opened)
            for aid, opened in d.opened.items():
                a = self.advisories[aid]
                overdue = day > opened + a.deadline
                flagged = a.exploited is not None and a.exploited <= day
                late += overdue
                exploited += flagged
                risk += d.criticality * a.severity * (10 if flagged else 1) * (5 if overdue else 1)
        result = {"day": day, "open_exposures": count, "overdue": late, "exploited_open": exploited, "risk": risk}
        if day == self.day:
            self.summary_cache = result
        else:
            if len(self.past_summaries) >= 256:
                self.past_summaries.pop(next(iter(self.past_summaries)))
            self.past_summaries[day] = result
        return result
