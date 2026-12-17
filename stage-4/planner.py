"""Estimate cumulative risk, then spend slots on their marginal fleet-wide reduction."""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from heapq import heapify, heappop, heappush
from itertools import accumulate
from operator import lshift

from history4 import accepted_until


def overdue_days(day, horizon, fix_by):
    return max(0, min(horizon, day + horizon - 1 - fix_by))


class PackageChoices:
    def __init__(self, package):
        # A newer available representative of the same exposure set works everywhere
        # an older one would work. Keep yanked-only sets for measuring installed risk.
        self.weights = [a.severity * (10000 if a.exploited is not None else 1000 + 9 * a.likelihood)
                        for a in package.issues]
        # Advancing past the last known safe version can make a risk unavoidable
        # until the next release. Charge one more weekly maintenance cycle for it.
        shared = package.ecosystem != "plain"
        self.locked_cost = {}
        locked_masks = {}
        costs = {0: 0}
        common = -1
        newest = {}
        for text in sorted(package.numbers, key=package.numbers.get, reverse=True):
            number, mask = package.numbers[text], package.coverage[text]
            locked = mask & common if shared else 0
            if locked not in costs:
                costs[locked] = 7 * sum(w for i, w in enumerate(self.weights) if locked & (1 << i))
            self.locked_cost[text] = costs[locked]
            locked_masks[text] = locked
            usable = text not in package.yanked
            value = (usable, number, text)
            signature = (mask, locked)
            if signature not in newest or value > newest[signature]:
                newest[signature] = value
            if usable:
                common &= mask
        self.locked_masks = locked_masks
        self.targets = sorted((num, text, mask) for (mask, _), (_, num, text) in newest.items())
        self.numbers = [number for number, _, _ in self.targets]
        self.available = sorted(package.numbers.values())
        self.index = {mask: i for i, (_, _, mask) in enumerate(self.targets)}
        self.package = package
        self.revision = package.revision
        self.day = None
        self.eligible = []
        later_sets = []
        for i in reversed(range(len(self.targets))):
            _, text, mask = self.targets[i]
            if text in package.yanked:
                continue
            locked = locked_masks[text]
            if shared and any(later & ~mask == 0 and future & ~locked == 0 for later, future in later_sets):
                continue
            self.eligible.append(i)
            later_sets.append((mask, locked))
        self.eligible.reverse()
        self.spans = []
        for a in package.issues:
            spans = [(bisect_left(self.numbers, lo) if lo is not None else 0,
                      bisect_left(self.numbers, hi) if hi is not None else len(self.numbers))
                     for lo, hi in a.ranges]
            merged = []
            for left, right in sorted(spans):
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
        delta = [0] * (len(self.targets) + 1)
        for index, cost in entries:
            for left, right in self.spans[index]:
                delta[left] += cost
                delta[right] -= cost
        return list(accumulate(delta))[:-1]

    def options(self, d, version, day, horizon):
        p = self.package
        start = bisect_right(self.numbers, p.numbers[version])
        if not self.eligible or self.eligible[-1] < start:
            return (), None
        mask = p.coverage[version]
        if horizon not in self.base:
            self.base[horizon] = self.costs(
                (i, w * (horizon + 4 * overdue_days(0, horizon, a.deadline)))
                for i, (w, a) in enumerate(zip(self.weights, p.issues)))
        extras = []
        until = None
        remaining = mask
        while remaining:
            bit = remaining & -remaining
            i = bit.bit_length() - 1
            remaining ^= bit
            a = p.issues[i]
            fix_by = d.opened[a.id] + a.deadline
            overdue = overdue_days(day, horizon, fix_by)
            if overdue < horizon and self.weights[i]:
                last_equal = max(day, fix_by - horizon + 1)
                until = last_equal if until is None else min(until, last_equal)
            extra = overdue - overdue_days(0, horizon, a.deadline)
            if extra and self.weights[i]:
                extras.append((i, 4 * extra * self.weights[i]))
        # Only unaccepted exposures require a closure. An acceptance applies to
        # its pair even if this upgrade would reopen the advisory.
        obligated = mask
        locked_discounts = []
        if d.acceptances:
            for i, a in enumerate(p.issues):
                end = accepted_until(d, a.id, day)
                if end is None:
                    continue
                bit = lshift(1, i)
                obligated &= ~bit
                days = min(horizon, end - day + 1)
                fix_by = d.opened.get(a.id, day) + a.deadline
                suppressed = days + 4 * overdue_days(day, days, fix_by)
                extras.append((i, -self.weights[i] * suppressed))
                future = min(7, end - day + 1 - days)
                if future:
                    locked_discounts.append((bit, self.weights[i] * future))
                # Tomorrow's horizon may include another day after expiry.
                until = day
        signature = (start, mask, self.locked_cost[version], horizon, tuple(extras),
                     obligated, tuple(locked_discounts), self.locked_masks[version] if locked_discounts else 0)
        if signature not in self.choices:
            forecast = self.base[horizon]
            if extras:
                forecast = [base + age for base, age in zip(forecast, self.costs(extras))]
            current_cost = forecast[self.index[mask]] + self.locked_cost[version]
            if locked_discounts:
                current_cost -= sum(cost for bit, cost in locked_discounts if self.locked_masks[version] & bit)
            choices = []
            for index in self.eligible[bisect_left(self.eligible, start):]:
                _, target, target_mask = self.targets[index]
                closes = bool(obligated & ~target_mask)
                # A paid shared target may also benefit a deployment whose
                # only closure is accepted. That row cannot trigger a purchase.
                if mask & ~target_mask or target_mask == mask:
                    gain = current_cost - forecast[index] - self.locked_cost[target]
                    if locked_discounts:
                        gain += sum(cost for bit, cost in locked_discounts if self.locked_masks[target] & bit)
                    choices.append((closes, gain, index, target))
            self.choices[signature] = tuple(choices)
        return self.choices[signature], until


def next_window(d, day):
    weekday = day % 7
    if weekday not in d.windows or (d.freezes and d.frozen_until(day) is not None):
        return 0
    gap = min((w - weekday) % 7 or 7 for w in d.windows)
    while d.freezes:
        end = d.frozen_until(day + gap)
        if end is None:
            break
        gap = end - day + min((w - end) % 7 or 7 for w in d.windows)
    return gap


def installed_options(d, name, version, pkg, day, horizon):
    cached = d.forecasts.get(name)
    if (cached is None or cached[0] != pkg.revision or cached[1] != horizon
            or (cached[2] is not None and day > cached[2])):
        catalog = pkg.catalog
        if catalog is None or catalog.revision != pkg.revision:
            catalog = pkg.catalog = PackageChoices(pkg)
        if catalog.day != day:
            catalog.choices.clear()
            catalog.day = day
        options, until = catalog.options(d, version, day, horizon)
        if options and pkg.ecosystem == "plain":
            options = (max(options),)
        lag = len(catalog.available) - bisect_right(catalog.available, pkg.numbers[version])
        cached = (pkg.revision, horizon, until, options, lag)
        d.forecasts[name] = cached
    return cached


def alternatives(fleet, day):
    for did, d in fleet.deployments.items():
        gap = next_window(d, day)
        if gap:
            horizon = min(gap + 2, 180)
            for name, version in d.packages.items():
                cached = installed_options(d, name, version, fleet.packages[name], day, horizon)
                options, lag = cached[3:]
                if options:
                    yield did, name, d.criticality, gap, lag, options


def individual_plan(fleet, day, slots, legacy):
    candidates = []
    for did, name, criticality, gap, lag, options in alternatives(fleet, day):
        closes, gain, _, target = options[0]
        if fleet.stage >= 4 and not closes:
            continue
        candidates.append((not closes, -gain * criticality, -gap * criticality, -lag, did, name, target))
    candidates.sort()
    if legacy:
        return [{"deployment_id": did, "package": name, "version": target}
                for _, _, _, _, did, name, target in candidates[:slots]]
    return [{"deployment_id": did, "ecosystem": name[0], "package": name[1], "version": target}
            for _, _, _, _, did, name, target in candidates[:slots]]


def legacy_upgrades(fleet, day, slots):
    return individual_plan(fleet, day, slots, True) if slots else []


def disjoint_plan(rows, scale, slots):
    # The fleet-wide marginal gain is fixed when each installed version has a
    # single candidate. Sum each group once, retaining original row order.
    totals = {}
    corrective = set()
    fallback = []
    candidates = []
    for index, (did, name, crit, gap, _, options) in enumerate(rows):
        closes, gain, rank, text = options[0]
        group = (name, -rank, did if name[0] == "plain" else "", text)
        candidates.append(group)
        if gain >= 0:
            totals[group] = totals.get(group, 0) + gain * crit * scale + (1 + closes) * crit * min(gap, 7)
            if closes:
                corrective.add(group)
        elif closes:
            fallback.append((-gain * crit, did, name, -rank, index, group))
    paid = set(sorted(corrective, key=lambda group: (-totals[group], group))[:slots])
    assigned = [g in paid and row[5][0][1] >= 0 for g, row in zip(candidates, rows)]
    if len(paid) < slots:
        for _, _, _, _, index, group in sorted(fallback):
            assigned[index] = True
            paid.add(group)
            if len(paid) == slots:
                break
    return [{"deployment_id": row[0], "ecosystem": row[1][0], "package": row[1][1], "version": group[3]}
            for row, group, include in zip(rows, candidates, assigned) if include]


def choose_upgrades(fleet, day, slots):
    if not slots:
        return []
    if all(eco == "plain" for eco, _ in fleet.packages):
        return individual_plan(fleet, day, slots, False)

    if (not fleet.has_dependencies
            and sum(len(d.packages) for d in fleet.deployments.values()) >= 2000):
        if fleet.disjoint_allocation is None:
            fleet.disjoint_allocation = SingleChoiceAllocation(fleet)
        assignments = fleet.disjoint_allocation.assignments(fleet, day, slots)
        if assignments is not None:
            return [{"deployment_id": did, "ecosystem": name[0], "package": name[1], "version": text}
                    for did, moves in assignments.items() for name, text in moves.items()]

    # Each group buys a released target once. A later group may improve a member
    # already covered by an earlier group. Its bid is only that incremental benefit.
    scale = 1 + 70 * len(fleet.deployments)
    rows = list(alternatives(fleet, day))
    if all(len(row[5]) == 1 for row in rows):
        return disjoint_plan(rows, scale, slots)
    groups = {}
    corrective_groups = set()
    pairs = []
    mandatory = []
    for did, name, crit, gap, lag, options in rows:
        pos = len(pairs)
        pairs.append((did, name))
        corrective_bid = False
        fallback = None
        for closes, gain, rank, text in options:
            if gain < 0:
                if closes and not corrective_bid and (fallback is None or gain >= fallback[0]):
                    fallback = (gain, rank, text)
                continue
            group = (name, -rank, did if name[0] == "plain" else "", text)
            # Within a tie in projected risk, favor corrections and scarce windows.
            if closes:
                corrective_groups.add(group)
                corrective_bid = True
            benefit = gain * crit * scale + (1 + closes) * crit * min(gap, 7)
            groups.setdefault(group, []).append((pos, benefit))
        # Every nonnegative corrective bid belongs to a group eligible for purchase.
        # Members with only harmful corrections need a fallback for the fill rule.
        if not corrective_bid and fallback is not None:
            gain, rank, text = fallback
            group = (name, -rank, did if name[0] == "plain" else "", text)
            mandatory.append((-gain * crit, did, name, -rank, pos, group))

    best = [0] * len(pairs)
    assignment = [None] * len(pairs)
    counts = {}
    # Buy a group for a correction; harmless additional members can share it.
    heap = [(-sum(score for _, score in groups[group]), group) for group in corrective_groups]
    heapify(heap)
    while heap and len(counts) < slots:
        previous, group = heappop(heap)
        members = groups[group]
        marginal = sum(score - best[i] for i, score in members if score > best[i])
        if not marginal:
            continue
        if marginal < -previous and heap and (-marginal, group) > heap[0]:
            heappush(heap, (-marginal, group))
            continue
        for i, score in members:
            old = assignment[i]
            if score < best[i] or (score == best[i] and old is not None and old[1] <= group[1]):
                continue
            if old is not None:
                counts[old] -= 1
                if counts[old] == 0:
                    del counts[old]
            best[i], assignment[i] = score, group
            counts[group] = counts.get(group, 0) + 1

    # The contract can require a correction even when it opens more risk than it closes.
    if len(counts) < slots:
        for _, _, _, _, pos, group in sorted(mandatory):
            if assignment[pos] is not None:
                continue
            assignment[pos] = group
            counts[group] = counts.get(group, 0) + 1
            if len(counts) == slots:
                break
    return [{"deployment_id": did, "ecosystem": name[0], "package": name[1], "version": group[3]}
            for (did, name), group in zip(pairs, assignment) if group is not None]


@dataclass
class DeploymentOffers:
    schedule: tuple | None = None
    rows: dict = field(default_factory=dict)
    expirations: list = field(default_factory=list)
    deadlines: dict = field(default_factory=dict)


MULTIPLE_CHOICES = object()


class SingleChoiceAllocation:
    """Maintain disjoint slot bids across scans, windows and deadline changes."""

    def __init__(self, fleet):
        self.states = {did: DeploymentOffers() for did in fleet.deployments}
        self.totals = {}
        self.corrective = {}
        self.harmful = set()
        self.multiple = 0
        self.scale = 1 + 70 * len(fleet.deployments)
        for d in fleet.deployments.values():
            d.changed_offers = set()

    def remove(self, offer):
        if offer is None:
            return
        if offer is MULTIPLE_CHOICES:
            self.multiple -= 1
            return
        group, score, closes, fallback = offer
        if fallback is not None:
            self.harmful.remove(fallback)
            return
        self.totals[group] -= score
        if not self.totals[group]:
            del self.totals[group]
        if closes:
            self.corrective[group] -= 1
            if not self.corrective[group]:
                del self.corrective[group]

    def add(self, did, name, crit, gap, options):
        if not options:
            return None
        if len(options) != 1:
            self.multiple += 1
            return MULTIPLE_CHOICES
        closes, gain, rank, target = options[0]
        group = (name, -rank, did if name[0] == "plain" else "", target)
        if gain < 0:
            if not closes:
                return None
            fallback = (-gain * crit, did, name, -rank, group)
            self.harmful.add(fallback)
            return group, 0, closes, fallback
        score = gain * crit * self.scale + (1 + closes) * crit * min(gap, 7)
        self.totals[group] = self.totals.get(group, 0) + score
        if closes:
            self.corrective[group] = self.corrective.get(group, 0) + 1
        return group, score, closes, None

    def assignments(self, fleet, day, slots):
        for did, d in fleet.deployments.items():
            gap = next_window(d, day)
            state = self.states[did]
            rows, expirations, deadlines = state.rows, state.expirations, state.deadlines
            key = gap, d.criticality
            dirty = d.changed_offers
            if state.schedule != key:
                dirty.update(rows)
                dirty.update(d.packages)
                expirations.clear()
                deadlines.clear()
                state.schedule = key
            while expirations and expirations[0][0] <= day:
                expires, name = heappop(expirations)
                if deadlines.get(name) == expires:
                    dirty.add(name)
            for name in dirty:
                self.remove(rows.pop(name, None))
                deadlines.pop(name, None)
                if not gap or name not in d.packages:
                    continue
                cached = installed_options(d, name, d.packages[name], fleet.packages[name],
                                           day, min(gap + 2, 180))
                until, options = cached[2], cached[3]
                if until is not None:
                    deadlines[name] = until + 1
                    heappush(expirations, (until + 1, name))
                offer = self.add(did, name, d.criticality, gap, options)
                if offer is not None:
                    rows[name] = offer
            dirty.clear()
            if len(expirations) > 2 * len(d.packages) + 8:
                expirations[:] = [(expires, name) for name, expires in deadlines.items()]
                heapify(expirations)
        if self.multiple:
            return None
        paid = set(sorted(self.corrective, key=lambda g: (-self.totals[g], g))[:slots])
        extra = set()
        if len(paid) < slots and self.harmful:
            all_groups = paid.copy()
            for _, did, name, _, group in sorted(self.harmful):
                extra.add((did, name))
                all_groups.add(group)
                if len(all_groups) == slots:
                    break
        result = {}
        for did, d in fleet.deployments.items():
            rows = self.states[did].rows
            selected = {}
            # Public row order follows deployment and inventory discovery order.
            for name in d.packages:
                offer = rows.get(name)
                if offer is not None:
                    group, _, _, fallback = offer
                    if (fallback is None and group in paid) or (fallback is not None and (did, name) in extra):
                        selected[name] = group[3]
            if selected:
                result[did] = selected
        return result
