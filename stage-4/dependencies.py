"""Dependency reachability and simultaneous, exposure-closing upgrade bundles."""
from bisect import bisect_left
from collections import defaultdict
from itertools import product
from types import SimpleNamespace
from operator import lshift

from planner import choose_upgrades, overdue_days, SingleChoiceAllocation
from history4 import accepted_until


def root_paths(installed, packages):
    edges = {}
    children = set()
    for name, version in installed.items():
        neighbors = packages[name].requirements.get(version, {}).keys() & installed.keys()
        edges[name] = neighbors
        children.update(neighbors)
    result = {name: [] for name in installed}
    for root in sorted(installed.keys() - children):
        seen = set()
        stack = [root]
        while stack:
            name = stack.pop()
            if name not in seen:
                seen.add(name)
                result[name].append(root[1])
                stack.extend(edges[name])
    return result


def holds(number, interval):
    lo, hi = interval
    return (lo is None or lo <= number) and (hi is None or number < hi)


def compatible(fleet, deployed, changes):
    for source, current in deployed.packages.items():
        version = changes.get(source, current)
        for target, interval in fleet.packages[source].requirements.get(version, {}).items():
            if source not in changes and target not in changes:
                continue
            final = changes.get(target, deployed.packages.get(target))
            if final is None or not holds(fleet.packages[target].numbers[final], interval):
                return False
    return True


class Catalog:
    """Keep representatives interchangeable for all known edges and exposures."""

    def __init__(self, packages):
        self.packages = packages
        self.incoming = defaultdict(set)
        self.sources = {n for n, pkg in packages.items() if pkg.requirements}
        self.bounds = defaultdict(set)
        self.versions = {}
        self.locked = {}
        self.adjacent = defaultdict(set)
        self.components = {}
        self.layouts = {}
        for source, pkg in packages.items():
            for edges in pkg.requirements.values():
                for target, interval in edges.items():
                    self.adjacent[source].add(target)
                    self.adjacent[target].add(source)
                    self.incoming[target].add(source)
                    self.bounds[target].add(interval)

        self.incoming = {target: sorted(sources) for target, sources in self.incoming.items()}

    def split(self, installed):
        key = tuple(sorted(installed))
        if key not in self.components:
            remaining = set(key)
            parts = []
            for root in key:
                if root not in remaining:
                    continue
                remaining.remove(root)
                part, stack = [root], [root]
                while stack:
                    node = stack.pop()
                    neighbors = remaining.intersection(self.adjacent.get(node, ()))
                    remaining.difference_update(neighbors)
                    stack.extend(neighbors)
                    part.extend(neighbors)
                parts.append(sorted(part))
            if len(self.components) >= 1024:
                self.components.clear()
            self.components[key] = parts
        return self.components[key]

    def layout(self, deployment):
        previous = deployment.graph_layout
        if previous is not None and previous.catalog is self:
            return previous
        key = frozenset(deployment.packages)
        result = self.layouts.get(key)
        if result is None:
            result = InstalledGraph(self, key)
            if len(self.layouts) >= 1024:
                self.layouts.clear()
            self.layouts[key] = result
        deployment.graph_layout = result
        return result

    def targets(self, name):
        if name not in self.versions:
            pkg = self.packages[name]
            texts = sorted(pkg.numbers, key=pkg.numbers.get)
            numbers = [pkg.numbers[t] for t in texts]
            changes = [0] * (len(texts) + 1)
            for i, (lo, hi) in enumerate(self.bounds.get(name, ())):
                if lo is None:
                    left = 0
                else:
                    left = bisect_left(numbers, lo)
                right = len(texts) if hi is None else bisect_left(numbers, hi)
                changes[left] ^= 1 << i
                changes[right] ^= 1 << i
            inevitable = -1
            locked = {}
            for text in reversed(texts):
                locked[text] = inevitable & pkg.coverage[text]
                if text not in pkg.yanked:
                    inevitable &= pkg.coverage[text]
            self.locked[name] = locked
            membership = 0
            representatives = {}
            oldest = {}
            for text, change in zip(texts, changes):
                membership ^= change
                if text not in pkg.yanked:
                    requirements = frozenset(pkg.requirements.get(text, {}).items())
                    signature = membership, requirements, pkg.coverage[text], locked[text]
                    oldest.setdefault(signature, text)
                    representatives[signature] = text
            self.versions[name] = sorted(set(representatives.values()) | set(oldest.values()), key=pkg.numbers.get, reverse=True)
        return self.versions[name]


class InstalledGraph:
    """Release choices and component order for one set of installed package names."""

    def __init__(self, catalog, installed):
        self.catalog = catalog
        self.components = catalog.split(installed)
        self.component = {n: i for i, part in enumerate(self.components) for n in part}
        self.sources = tuple(catalog.sources.intersection(installed))
        self.impossible = {
            n: {v for v, reqs in catalog.packages[n].requirements.items()
                if any(target not in installed for target in reqs)}
            for n in self.sources
        }
        self.release_count = sum(len(catalog.packages[n].numbers) for n in installed)
        self.fixes = {}

    def corrections(self, name, current, exposed):
        key = name, current, exposed
        if key not in self.fixes:
            pkg = self.catalog.packages[name]
            absent = self.impossible.get(name, ())
            self.fixes[key] = [target for target in self.catalog.targets(name)
                               if pkg.numbers[target] > pkg.numbers[current] and target not in absent
                               and exposed & ~pkg.coverage[target]]
        return self.fixes[key]


class DeploymentSearch:
    def __init__(self, d, catalog, day):
        self.d = d
        self.catalog = catalog
        self.day = day
        self.horizon = min((w - day) % 7 or 7 for w in d.windows) + 2
        self.chosen = {}
        self.members = [d.deployment_id]
        self.domains = {}
        self.gains = {}
        self.future = {}
        self.future_prices = {}
        self.forecast_limit = 512
        self.solutions = {}

    def group(self, name, text):
        return (self.d.deployment_id if name[0] == "plain" else "", name, text)

    def domain(self, name):
        if name not in self.domains:
            pkg = self.catalog.packages[name]
            current = pkg.numbers[self.d.packages[name]]
            self.domains[name] = [v for v in self.catalog.targets(name) if pkg.numbers[v] > current]
        return self.domains[name]

    def gain(self, name, text):
        key = name, text
        if key not in self.gains:
            pkg = self.catalog.packages[name]
            old = pkg.coverage[self.d.packages[name]]
            new = pkg.coverage[text]
            locked = self.catalog.locked[name]
            old_locked, new_locked = locked[self.d.packages[name]], locked[text]
            diff = (old ^ new) | (old_locked ^ new_locked)
            score = 0
            while diff:
                bit = diff & -diff
                diff ^= bit
                a = pkg.issues[bit.bit_length() - 1]
                opening = self.d.opened.get(a.id, self.day)
                end = self.d.acceptance_ends.get(a.id)
                skipped = min(self.horizon, end - self.day + 1) if end is not None else 0
                days = self.horizon - skipped
                late = overdue_days(self.day + skipped, days, opening + a.deadline)
                weight = a.severity * (10000 if a.exploited is not None else 1000 + 9 * a.likelihood)
                if (old ^ new) & bit:
                    score += (1 if old & bit else -1) * weight * (days + 4 * late)
                if (old_locked ^ new_locked) & bit:
                    # A version above the last known fix can strand this exposure
                    # beyond the next maintenance cycle, even when demand rises.
                    remaining = min(30, max(0, self.day + self.horizon + 29 - end)) if end is not None else 30
                    score += (1 if old_locked & bit else -1) * weight * remaining
            self.gains[key] = self.d.criticality * score
        return self.gains[key]

    def opportunity_cost(self, root, bundle):
        key = tuple(sorted(bundle.items()))
        if key not in self.future_prices:
            self.future_prices[key] = self.future_cost(root, bundle)
        return self.future_prices[key]

    def future_cost(self, root, bundle):
        # On a small connected component compare the best future risk still
        # reachable after this bundle with the best attainable before buying it.
        if root not in self.future:
            installed = self.d.packages
            names = list(installed)
            size = 1
            for name in names:
                size *= 1 + len(self.domain(name))
            forecast = None
            if len(names) > 1 and size <= self.forecast_limit:
                domains = [[installed[n], *self.domain(n)] for n in names]
                costs = []
                order = []
                weights = []
                for name, choices in zip(names, domains):
                    pkg = self.catalog.packages[name]
                    order.append({v: i for i, v in enumerate(sorted(choices, key=pkg.numbers.get))})
                    weights.append(sum(a.severity * (10000 if a.exploited is not None else 1000 + 9 * a.likelihood)
                                       for a in pkg.issues) * self.d.criticality * 30 // max(1, len(pkg.issues) * (len(choices) - 1)))
                    prices = {}
                    for t in choices:
                        total = 0
                        for i, a in enumerate(pkg.issues):
                            if pkg.coverage[t] & (1 << i):
                                age = self.d.opened.get(a.id, self.day)
                                end = self.d.acceptance_ends.get(a.id)
                                skipped = min(30, end - self.day + 1) if end is not None else 0
                                late = overdue_days(self.day + skipped, 30 - skipped, age + a.deadline)
                                total += a.severity * (10000 if a.exploited is not None else 1000 + 9 * a.likelihood) * (30 - skipped + 4 * late)
                        prices[t] = total * self.d.criticality
                    costs.append(prices)
                futures = []
                for outcome in product(*domains):
                    changes = {n: t for n, t in zip(names, outcome) if t != installed[n]}
                    if compatible(self.catalog, self.d, changes):
                        cost = sum(prices[t] for prices, t in zip(costs, outcome))
                        ranks = tuple(ranks[t] for ranks, t in zip(order, outcome))
                        futures.append((cost, ranks))
                forecast = names, sorted(futures), order, weights, list(map(max, zip(*(ranks for _, ranks in futures))))
            self.future.update((n, forecast) for n in names)
        forecast = self.future[root]
        if forecast is None:
            return 0
        names, futures, order, weights, maxima = forecast
        limits = [(i, order[i][bundle[n]]) for i, n in enumerate(names) if n in bundle]
        reachable = [(cost, ranks) for cost, ranks in futures if all(ranks[i] >= v for i, v in limits)]
        if not reachable:
            return 0
        # Losing a path to newer dependency versions can strand the deployment
        # when another advisory arrives, even if today's exposures can all close.
        reduced = map(max, zip(*(ranks for _, ranks in reachable)))
        flexibility = sum((before - after) * weight for before, after, weight in zip(maxima, reduced, weights))
        return reachable[0][0] - futures[0][0] + flexibility

    def complete(self, root, target, paid, budget):
        """Branch only on a package that every completion must change.

        A broken edge touching a fixed target forces its other endpoint to move.
        Assigning a version never installs a missing node or changes a previous bid.
        Each branch fixes another package, including in cycles.
        """
        if root[0] == "plain":
            if budget == 0:
                return None
            state = root, target, tuple(sorted(self.chosen.items())), min(budget, len(self.d.packages) - len(self.chosen))
            if state in self.solutions:
                return self.solutions[state]
        additions = {}
        versions = self.d.packages
        packages = self.catalog.packages

        def search(name, text, available):
            if self.group(name, text) not in paid:
                if not available:
                    return False
                available -= 1
            additions[name] = text
            needs = defaultdict(list)
            # Check each incident edge at final versions. An unchanged/unchanged
            # violation is immaterial, including elsewhere on the deployment.
            for source, selected in additions.items():
                pkg = packages[source]
                for dest, interval in pkg.requirements.get(selected, {}).items():
                    current = additions.get(dest, self.chosen.get(dest, versions.get(dest)))
                    if current is None:
                        return False
                    if not holds(packages[dest].numbers[current], interval):
                        if dest in additions or dest in self.chosen:
                            return False
                        needs[dest].append((None, interval))
                for parent in self.catalog.incoming.get(source, ()):
                    if parent not in versions or parent in additions:
                        continue
                    parent_pkg = packages[parent]
                    parent_ver = self.chosen.get(parent, versions[parent])
                    interval = parent_pkg.requirements.get(parent_ver, {}).get(source)
                    if interval is not None and not holds(pkg.numbers[selected], interval):
                        if parent in self.chosen:
                            return False
                        needs[parent].append((source, pkg.numbers[selected]))
            if not needs:
                return True
            best_name, best_options = None, None
            for dest, constraints in needs.items():
                pkg = packages[dest]
                options = []
                for v in self.domain(dest):
                    free = self.group(dest, v) in paid
                    if not available and not free:
                        continue
                    edges = pkg.requirements.get(v, {})
                    for source, value in constraints:
                        if source is None:
                            valid = holds(pkg.numbers[v], value)
                        else:
                            valid = source not in edges or holds(value, edges[source])
                        if not valid:
                            break
                    else:
                        options.append((not free, -self.gain(dest, v), pkg.numbers[v], v))
                if not options:
                    return False
                if best_options is None or len(options) < len(best_options):
                    best_name, best_options = dest, options
            for _, _, _, v in sorted(best_options):
                if search(best_name, v, available):
                    return True
                additions.pop(best_name, None)
            return False

        answer = additions if search(root, target, budget) else None
        if root[0] == "plain":
            self.solutions[state] = answer
        return answer


def current_acceptances(d, day):
    return {aid: end for aid in d.acceptances if (end := accepted_until(d, aid, day)) is not None}


def required_mask(pkg, current, accepted):
    mask = pkg.coverage[current]
    if accepted:
        for i, advisory in enumerate(pkg.issues):
            if advisory.id in accepted:
                mask &= ~lshift(1, i)
    return mask


def repair_allocation(fleet, catalog, day, slots, proposed):
    """Retain legal parts of a large relaxed fleet allocation, then repair its gaps."""
    paid = set()
    chosen = {}
    broken = []
    had_conflicts = False
    templates = {}

    def model(d, names):
        inventory = {n: d.packages[n] for n in names}
        view = SimpleNamespace(deployment_id=d.deployment_id, packages=inventory, opened=d.opened,
                               criticality=d.criticality, windows=d.windows, acceptance_ends=current_acceptances(d, day))
        search = DeploymentSearch(view, catalog, day)
        signature = tuple(inventory.items())
        shared = templates.setdefault(signature, search)
        search.domains = shared.domains
        if names[0][0] == "plain":
            search.solutions = shared.solutions
        return search

    # Most changes already form legal connected components. Inspect only
    # installed packages that declare an edge in the release catalog.
    for did, moves in proposed.items():
        d = fleet.deployments[did]
        graph = catalog.layout(d)
        current = chosen[did] = moves.copy()
        conflicts = set()
        for n in graph.sources:
            pkg = fleet.packages[n]
            for dest, bounds in pkg.requirements.get(moves.get(n, d.packages[n]), {}).items():
                if n not in moves and dest not in moves:
                    continue
                version = moves.get(dest, d.packages.get(dest))
                if version is None or not holds(fleet.packages[dest].numbers[version], bounds):
                    conflicts.add(graph.component[n])
                    break
        if conflicts:
            had_conflicts = True
            for index in sorted(conflicts):
                names = graph.components[index]
                if len(names) == 1:
                    # No other installed node can fix a missing dependency.
                    current.pop(names[0], None)
                    continue
                feasible = {}
                for n in names:
                    if n in current:
                        target = current.pop(n)
                        if target not in graph.impossible.get(n, ()):
                            feasible[n] = target
                if feasible:
                    broken.append((model(d, names), feasible))
        paid.update((did if n[0] == "plain" else "", n, t) for n, t in current.items())

    def buy(search, name, target):
        bundle = search.complete(name, target, paid, slots - len(paid))
        if bundle is None:
            return False
        search.chosen.update(bundle)
        chosen.setdefault(search.d.deployment_id, {}).update(bundle)
        paid.update(search.group(n, t) for n, t in bundle.items())
        return True

    for search, moves in broken:
        for name, target in moves.items():
            if name not in search.chosen:
                buy(search, name, target)
    # Resolve any remaining slack. Generate candidates lazily: a large plan
    # commonly needs just one more closure after a partial component is removed.
    while had_conflicts and len(paid) < slots:
        changed = False
        for did, d in fleet.deployments.items():
            if day % 7 not in d.windows or d.frozen_until(day) is not None or not d.opened:
                continue
            fixed = chosen.get(did, {})
            accepted = current_acceptances(d, day)
            graph = catalog.layout(d)
            for names in graph.components:
                if len(paid) == slots:
                    break
                search = None
                for name in names:
                    if name in fixed or len(paid) == slots:
                        continue
                    exposed = required_mask(fleet.packages[name], d.packages[name], accepted)
                    if not exposed:
                        continue
                    targets = graph.corrections(name, d.packages[name], exposed)
                    if not targets:
                        continue
                    if len(names) == 1:
                        target = targets[0]
                        fixed = chosen.setdefault(did, {})
                        fixed[name] = target
                        paid.add((did if name[0] == "plain" else "", name, target))
                        changed = True
                        continue
                    if search is None:
                        search = model(d, names)
                        search.chosen.update((n, fixed[n]) for n in names if n in fixed)
                    for target in targets:
                        if buy(search, name, target):
                            fixed = chosen[did]
                            changed = True
                            break
            if len(paid) == slots:
                break
        if not changed:
            break
    return [{"deployment_id": did, "ecosystem": n[0], "package": n[1], "version": t}
            for did, choices in chosen.items() for n, t in choices.items()]


def dependent_upgrades(fleet, day, slots, revision=2):
    if slots == 0:
        return []
    catalog = fleet.dependency_catalog
    if catalog is None:
        catalog = fleet.dependency_catalog = Catalog(fleet.packages)
    choices = sum(catalog.layout(d).release_count for d in fleet.deployments.values())
    large = revision >= 2 and choices > 30_000
    if large and any(eco != "plain" for eco, _ in fleet.packages):
        if fleet.disjoint_allocation is None:
            fleet.disjoint_allocation = SingleChoiceAllocation(fleet)
        assignments = fleet.disjoint_allocation.assignments(fleet, day, slots)
        if assignments is not None:
            return repair_allocation(fleet, catalog, day, slots, assignments)
    proposal = choose_upgrades(fleet, day, slots)
    if not proposal:
        return []
    assignments = defaultdict(dict)
    for row in proposal:
        assignments[row["deployment_id"]][row["ecosystem"], row["package"]] = row["version"]
    if large:
        return repair_allocation(fleet, catalog, day, slots, assignments)
    if all((revision >= 2 or all(not catalog.adjacent[n].intersection(fleet.deployments[did].packages)
                                 for n in chosen)) and compatible(fleet, fleet.deployments[did], chosen)
           for did, chosen in assignments.items()):
        return proposal
    # Components cannot constrain one another. Identical non-plain components
    # share every target slot and can be planned together at their combined weight.
    models = {}
    templates = {}
    for d in fleet.deployments.values():
        if day % 7 not in d.windows or d.frozen_until(day) is not None or not d.opened:
            continue
        accepted = defaultdict(list)
        for aid, end in current_acceptances(d, day).items():
            accepted[fleet.advisories[aid].package].append((aid, end))
        openings = defaultdict(list)
        for aid, opened in d.opened.items():
            openings[fleet.advisories[aid].package].append((aid, opened))
        for names in catalog.split(d.packages):
            ages = tuple(sorted(pair for n in names for pair in openings.get(n, ())))
            if not ages:
                continue
            ends = tuple(sorted(pair for n in names for pair in accepted.get(n, ())))
            versions = tuple((n, d.packages[n]) for n in names)
            gap = min((w - day) % 7 or 7 for w in d.windows)
            key = (d.deployment_id if names[0][0] == "plain" else "", versions, ages, gap, ends)
            if key in models:
                model = models[key]
                model.members.append(d.deployment_id)
                model.d.criticality += d.criticality
            else:
                view = SimpleNamespace(deployment_id=d.deployment_id, packages=dict(versions), opened=dict(ages),
                                       windows=d.windows, criticality=d.criticality, acceptance_ends=dict(ends))
                model = models[key] = DeploymentSearch(view, catalog, day)
                if names[0][0] == "plain":
                    signature = versions, ages, gap, ends, d.criticality
                    shared = templates.setdefault(signature, model)
                    model.domains, model.gains = shared.domains, shared.gains
                    model.future, model.future_prices = shared.future, shared.future_prices
                    model.solutions = shared.solutions
    searches = models.values()
    bids = defaultdict(list)
    distinct_models = len({id(model.domains) for model in searches})
    evaluation_limit = min(512, 12000 // max(1, distinct_models))
    for search in searches:
        search.forecast_limit = evaluation_limit
        for name, old in search.d.packages.items():
            pkg = fleet.packages[name]
            exposed = required_mask(pkg, old, search.d.acceptance_ends)
            if not exposed:
                continue
            for v in search.domain(name):
                if exposed & ~pkg.coverage[v]:
                    bids[search.group(name, v)].append((search, name, v))

    # Price a shared target by all the deployments it can protect. Include the
    # risk and distinct slots of its prerequisite bundle when prioritizing bids.
    ranking = []
    paid = set()
    recent = sorted(fleet.plan_slots[-28:])
    urgency = {}
    for size in range(1, min(slots, 30) + 1):
        # A coordinated move can wait several windows for enough capacity. Use
        # recent observed slot budgets with one uniformly distributed prior day.
        chances = (len(recent) - bisect_left(recent, size)) * slots + slots - size + 1
        urgency[size] = min(7_000, 1000 * (len(recent) + 1) * slots // chances)

    for group, members in bids.items():
        profitable, fallback = [], []
        for search, name, v in members:
            bundle = search.complete(name, v, paid, slots)
            if bundle is None:
                continue
            gain = sum(search.gain(n, t) for n, t in bundle.items()) - search.opportunity_cost(name, bundle)
            cost = {search.group(n, t) for n, t in bundle.items()}
            if gain > 0:
                gain = gain * urgency.get(len(cost), 7000) // 1000
            row = (gain, cost, search, name, v)
            (profitable if gain > 0 else fallback).append(row)
        if profitable:
            gain = sum(row[0] for row in profitable)
            cost = set().union(*(row[1] for row in profitable))
            profitable.sort(key=lambda row: -row[0] // len(row[1]))
            ranking.append((False, -(gain // len(cost)), -gain, group, profitable))
        # A harmful prerequisite bundle can still be mandatory. Rank those by
        # individual loss, so sharing a slot does not amplify a forecast loss.
        for row in fallback:
            ranking.append((True, len(row[1]), -row[0], group, [row]))
    ranking.sort(key=lambda bid: bid[:4])
    while True:
        changed = False
        for secondary, _, _, _, members in ranking:
            for _, _, search, name, v in members:
                if name in search.chosen or (secondary and len(paid) == slots):
                    continue
                bundle = search.complete(name, v, paid, slots - len(paid))
                if bundle:
                    search.chosen.update(bundle)
                    paid.update(search.group(n, t) for n, t in bundle.items())
                    changed = True
        if not changed:
            break
    chosen = defaultdict(dict)
    for search in searches:
        for did in search.members:
            chosen[did].update(search.chosen)
    # Add safe members of a purchased shared slot when advancing their release
    # preserves coverage and the source's declared dependency constraints.
    shared = defaultdict(list)
    for did, name, target in sorted(paid):
        if not did:
            shared[name].append(target)
    for did, d in fleet.deployments.items():
        if not shared or day % 7 not in d.windows or d.frozen_until(day) is not None:
            continue
        changes = chosen[did]
        for name, current in d.packages.items():
            if name in changes or name not in shared:
                continue
            pkg = fleet.packages[name]
            for target in sorted(shared[name], key=pkg.numbers.get, reverse=True):
                if (pkg.numbers[target] <= pkg.numbers[current] or pkg.coverage[target] & ~pkg.coverage[current]
                        or pkg.requirements.get(target) != pkg.requirements.get(current)):
                    continue
                changes[name] = target
                if compatible(fleet, d, changes):
                    break
                del changes[name]
    return [{"deployment_id": did, "ecosystem": name[0], "package": name[1], "version": text}
            for did, changes in chosen.items() for name, text in changes.items()]
