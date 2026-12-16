"""Choose upgrades by cumulative marginal exposure loss until a later maintenance window."""
from bisect import bisect_left, bisect_right
from itertools import accumulate

from contract import fields, require


def overdue_days(day, horizon, fix_by):
    return max(0, min(horizon, day + horizon - 1 - fix_by))


class PackageChoices:
    def __init__(self, package):
        # Equal exposure sets have identical known loss. The newest covers every caller
        # that could choose an older member of that set.
        newest = {}
        for version, mask in package.coverage.items():
            number = package.numbers[version]
            if mask not in newest or number > newest[mask][0]:
                newest[mask] = (number, version)
        self.targets = sorted((n, v, mask) for mask, (n, v) in newest.items())
        self.numbers = [n for n, _, _ in self.targets]
        self.available = sorted(package.numbers.values())
        self.index = {mask: i for i, (_, _, mask) in enumerate(self.targets)}
        self.package = package
        self.weights = [a.severity * (10000 if a.exploited is not None else 1000 + 9 * a.likelihood)
                        for a in package.issues]
        self.spans = []
        for a in package.issues:
            merged = []
            for lo, hi in sorted(a.ranges):
                left, right = bisect_left(self.numbers, lo), bisect_left(self.numbers, hi)
                if left == right:
                    continue
                if merged and left <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], right))
                else:
                    merged.append((left, right))
            self.spans.append(merged)
        self.base = {}
        self.choices = {}

    def costs(self, entries):
        # Range additions score every released target together, even for overlapping ranges.
        delta = [0] * (len(self.targets) + 1)
        for index, cost in entries:
            for left, right in self.spans[index]:
                delta[left] += cost
                delta[right] -= cost
        return list(accumulate(delta))[:-1]

    def best(self, d, version, day, horizon):
        package = self.package
        current = package.numbers[version]
        start = bisect_right(self.numbers, current)
        if start == len(self.targets):
            return None
        mask = package.coverage[version]
        if horizon not in self.base:
            self.base[horizon] = self.costs(
                (i, w * (horizon + 4 * overdue_days(0, horizon, a.deadline)))
                for i, (w, a) in enumerate(zip(self.weights, package.issues)))
        # Retaining an old exposure retains its deadline. Starting a new exposure gets
        # the full SLA. Only the additional overdue days differ from the base forecast.
        extras = []
        remaining = mask
        while remaining:
            bit = remaining & -remaining
            i = bit.bit_length() - 1
            remaining ^= bit
            a = package.issues[i]
            overdue = overdue_days(day, horizon, d.opened[a.id] + a.deadline)
            extra = overdue - overdue_days(0, horizon, a.deadline)
            if extra and self.weights[i]:
                extras.append((i, 4 * extra * self.weights[i]))
        signature = (start, mask, horizon, tuple(extras))
        if signature in self.choices:
            return self.choices[signature]
        forecast = self.base[horizon]
        if extras:
            forecast = [base + age for base, age in zip(forecast, self.costs(extras))]
        current_cost = forecast[self.index[mask]]
        correction = preventive = None
        for index in range(start, len(self.targets)):
            number, target, target_mask = self.targets[index]
            gain = current_cost - forecast[index]
            if mask & ~target_mask:
                candidate = (gain, number, target)
                if correction is None or candidate > correction:
                    correction = candidate
            elif not (target_mask & ~mask):
                preventive = target
        if correction is not None:
            result = (True, correction[0], correction[2])
        elif preventive is not None:
            result = (False, 0, preventive)
        else:
            result = None
        self.choices[signature] = result
        return result


def choose_upgrades(fleet, day, slots):
    if not slots:
        return []
    weekday = day % 7
    catalogs = {}
    candidates = []
    for d in fleet.deployments.values():
        if weekday not in d.windows:
            continue
        # A deferred upgrade waits for its next window, and may still compete for a slot.
        gap = min((w - weekday) % 7 or 7 for w in d.windows)
        horizon = gap + 2
        for name, version in d.packages.items():
            if name not in catalogs:
                catalogs[name] = PackageChoices(fleet.packages[name])
            catalog = catalogs[name]
            choice = catalog.best(d, version, day, horizon)
            if choice is None:
                continue
            corrective, gain, target = choice
            lag = len(catalog.available) - bisect_right(catalog.available, catalog.package.numbers[version])
            candidates.append((not corrective, -gain * d.criticality, -gap * d.criticality,
                               -lag, d.deployment_id, name, target))
    candidates.sort()
    return [{"deployment_id": did, "package": name, "version": target}
            for _, _, _, _, did, name, target in candidates[:slots]]

def validate_saved_plan(fleet, body, result):
    # Transfer preserves the decision actually returned. A historical plan needs only
    # the catalog and windows at its own day to check its legality.
    fields(result, ("plan",))
    plan = result["plan"]
    fields(plan, ("day", "slots", "upgrades"))
    require(type(plan["day"]) is int and type(plan["slots"]) is int)
    require(plan["day"] == body["day"] and plan["slots"] == body["slots"])
    upgrades = plan["upgrades"]
    require(type(upgrades) is list and len(upgrades) <= body["slots"])
    weekday = body["day"] % 7
    chosen = set()
    for u in upgrades:
        fields(u, ("deployment_id", "package", "version"))
        did, name, target = u["deployment_id"], u["package"], u["version"]
        d = fleet.deployments[did]
        pkg = fleet.packages[name]
        require(weekday in d.windows and pkg.numbers[target] > pkg.numbers[d.packages[name]])
        require((did, name) not in chosen)
        chosen.add((did, name))
    if len(upgrades) == body["slots"]:
        return
    fixable = {}
    for did, d in fleet.deployments.items():
        if weekday not in d.windows:
            continue
        for name, version in d.packages.items():
            if (did, name) in chosen:
                continue
            if name not in fixable:
                pkg = fleet.packages[name]
                versions = set()
                common = -1
                for v in sorted(pkg.numbers, key=pkg.numbers.get, reverse=True):
                    if pkg.coverage[v] & ~common:
                        versions.add(v)
                    common &= pkg.coverage[v]
                fixable[name] = versions
            require(version not in fixable[name], "Historical plan left a corrective slot unused")
