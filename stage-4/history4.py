"""Reconstruct the affected deployment after an out-of-order scan."""
from bisect import bisect_left, bisect_right
from heapq import merge
from operator import itemgetter, lshift


def deadline_days(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def edition_at(advisory, moment):
    # Before the first revision an imported advisory has its publication values.
    index = bisect_right(advisory.editions, moment, key=itemgetter(0)) - 1
    return advisory.editions[index] if index >= 0 else None


def advisory_at(advisory, day, known):
    severity, deadline = advisory.severity, advisory.deadline
    if advisory.editions and advisory.editions[-1][0][0] > day:
        _, _, severity, deadline = edition_at(advisory, (day + 1, -1))
    flagged = (advisory.exploited is not None and advisory.exploited <= day
               and (known is None or advisory.flag_day <= known))
    return severity, deadline, flagged


def historical_mask(pkg, version, moment):
    if version is None:
        return 0
    if not pkg.moments or moment >= pkg.moments[-1]:
        return pkg.coverage[version]
    index = bisect_right(pkg.moments, moment)
    cache_key = version, index
    if cache_key not in pkg.past_masks:
        number = pkg.numbers[version]
        mask = 0
        for i, a in enumerate(pkg.issues):
            edition = edition_at(a, moment)
            if edition and any((lo is None or lo <= number) and (hi is None or number < hi)
                               for lo, hi in edition[1]):
                mask |= lshift(1, i)
        pkg.past_masks[cache_key] = mask
    return pkg.past_masks[cache_key]


def set_inventory(fleet, opened, before, after, moment):
    day = moment[0]
    for name in before.keys() | after.keys():
        old, new = before.get(name), after.get(name)
        if old == new:
            continue
        pkg = fleet.packages[name]
        previous = historical_mask(pkg, old, moment)
        current = historical_mask(pkg, new, moment)
        changed = previous ^ current
        while changed:
            bit = changed & -changed
            aid = pkg.issues[bit.bit_length() - 1].id
            if current & bit:
                opened[aid] = day
            else:
                opened.pop(aid)
            changed ^= bit


def effective_state(d, day, known):
    if known is not None:
        changes = d.prior_knowledge.get(day)
        if changes:
            idx = bisect_right(changes, known, key=itemgetter(0))
            if idx < len(changes):
                return changes[idx][1]
    return d.at(day)


def record_scan(d, day, sequence):
    d.scan_events.setdefault(day, []).append((sequence, d.packages, d.scan_text))


def reconstruct_scan(fleet, d, day, inventory, display):
    """Insert the scan as the last effective moment on its day.

    Once the next scan day ends, inventory is identical to the existing timeline.
    Only an opening date can then propagate, and only until its first gap.
    """
    from fleet import DeploymentState

    highest = fleet.day
    snapshot = d.snapshot()
    start = bisect_left(d.history, day, key=itemgetter(0))
    replacement = []
    if d.since < day:
        replacement.append((d.since, snapshot))
    seq = fleet.moment_sequence
    d.scan_events.setdefault(day, []).append((seq, inventory, display))
    packages, spelling, scanned = inventory, display, day
    before = snapshot if day >= d.since else d.at(day)
    opened = before.opened.copy()
    set_inventory(fleet, opened, before.packages, packages, (day, seq))
    converged_day = None
    corrections = {}
    for t in range(day, highest + 1):
        old = snapshot if t >= d.since else d.at(t)
        if converged_day is not None:
            packages, spelling, scanned = old.packages, old.scan_text, old.last_scan_day
            corrections = {aid: start_day for aid, start_day in corrections.items()
                           if aid in old.opened and old.opened[aid] <= converged_day}
            opened = {**old.opened, **corrections} if corrections else old.opened
        elif t > day:
            scans = d.scan_events.get(t, ())
            coverage = fleet.coverage_events.get(t, ())
            if scans or coverage:
                opened = opened.copy()
                for order, data, extra in merge(scans, coverage, key=itemgetter(0)):
                    if isinstance(data, dict):
                        set_inventory(fleet, opened, packages, data, (t, order))
                        packages, spelling, scanned = data, extra, t
                    else:
                        # A range change can open or close without any scan.
                        a = data
                        if a.package in packages:
                            number = fleet.packages[a.package].numbers[packages[a.package]]
                            if any((lo is None or lo <= number) and (hi is None or number < hi)
                                   for lo, hi in extra):
                                opened.setdefault(a.id, t)
                            else:
                                opened.pop(a.id, None)
                if scans:
                    converged_day = t
                    corrections = {aid: value for aid, value in opened.items() if old.opened[aid] != value}
        if converged_day is not None and not corrections:
            # This scan restored the original inventory and opening dates. Keep
            # all later checkpoints, cached receipts and live planner offers.
            if t < d.since:
                stop = bisect_right(d.history, t, key=itemgetter(0))
                replacement.append((t, old))
                d.history[start:stop] = replacement
            else:
                d.history[start:] = replacement
                d.since = t
            return
        if t < highest:
            undo = d.prior_knowledge.setdefault(t, [])
            if not undo or undo[-1][0] != highest:
                undo.append((highest, old))
            state = DeploymentState(d.deployment_id, d.team_id, old.criticality, old.windows,
                                    packages, opened, scanned, spelling)
            replacement.append((t, state))
    d.history[start:] = replacement
    if d.changed_offers is not None:
        d.changed_offers.update(d.packages)
        d.changed_offers.update(packages)
    d.forecasts.clear()
    if d.graph_layout is not None and d.packages.keys() != packages.keys():
        d.graph_layout = None
    d.packages, d.scan_text, d.opened = packages, spelling, opened
    d.since, d.last_scan_day = highest, scanned
    d.shared_opened = True
    d.wire_packages = d.roots = None


def accepted_until(d, aid, day):
    periods = d.acceptances.get(aid)
    if periods:
        index = bisect_right(periods, day, key=itemgetter(0)) - 1
        if index >= 0 and periods[index][1] >= day:
            return periods[index][1]
    return None
