"""Exposure wire types. Validate shape before consulting mutable fleet state."""
import json
import re
from functools import cache, lru_cache

from versions import ECOSYSTEMS, version_key

try:
    from msgspec import MsgspecError, json as fast_json
except ImportError:
    fast_json = None
    CODEC_ERRORS = (ValueError, OverflowError)
else:
    CODEC_ERRORS = (MsgspecError, ValueError, OverflowError)


class Problem(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.body = {"error": {"code": code, "message": message or code.replace("_", " ")}}


def require(condition, message="Invalid request"):
    if not condition:
        raise Problem(422, "validation_failed", message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate field")
    return result


def decode(data):
    require(data is not None, "Malformed body framing")
    def nonfinite(_):
        raise ValueError()
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                           parse_constant=nonfinite)
    except (ValueError, RecursionError):
        raise Problem(422, "validation_failed", "Malformed JSON") from None
    require(type(value) is dict, "Expected a JSON object")
    return value


def encode(value):
    if fast_json is not None:
        try:
            data = fast_json.encode(value)
            if data.isascii() and b"\x7f" not in data:
                return data
        except CODEC_ERRORS:
            pass
    # Preserve Stage 1 ASCII escaping, including historical token and key spellings.
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def journal_value(raw):
    if fast_json is not None:
        try:
            return fast_json.decode(raw)
        except CODEC_ERRORS:
            pass
    return json.loads(raw)


@cache
def field_sets(required, optional):
    must = frozenset(required)
    return must, must.union(optional)


def fields(value, required, optional=()):
    must, allowed = field_sets(required, optional)
    require(type(value) is dict and must <= value.keys() <= allowed,
            "Missing or unknown field")


def validate_read_body(raw):
    if raw != b"":
        fields(decode(raw), ())


def integer(value, low, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high),
            "Invalid integer")


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def matches(value, pattern):
    require(type(value) is str and pattern.fullmatch(value), "Invalid name or version")


def token(value):
    require(type(value) is str and value, "Expected a nonempty token")


def windows(value):
    require(type(value) is list and value, "Expected maintenance windows")
    for w in value:
        integer(w, 0, 6)
    require(len(set(value)) == len(value), "Duplicate maintenance window")


def ecosystem(body):
    value = body.get("ecosystem", "plain")
    require(value in ECOSYSTEMS, "Unknown ecosystem")
    return value


def version(eco, value):
    require(type(value) is str and len(value) <= 64, "Invalid version")
    try:
        return version_key(eco, value)
    except ValueError:
        raise Problem(422, "validation_failed", "Invalid version") from None


@lru_cache(maxsize=16384)
def check_entry(eco, name, text):
    require(eco in ECOSYSTEMS, "Unknown ecosystem")
    matches(name, PACKAGE)
    version(eco, text)
    return eco, name


def validate_reset(b):
    fields(b, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    require(type(b["teams"]) is list and type(b["deployments"]) is list)
    tokens = [b[key] for key in ("feed_token", "scanner_token", "ops_token")]
    teams = set()
    for t in b["teams"]:
        fields(t, ("team_id", "token"))
        matches(t["team_id"], ID)
        require(t["team_id"] not in teams, "Duplicate team id")
        teams.add(t["team_id"])
        tokens.append(t["token"])
    for value in tokens:
        token(value)
    require(len(set(tokens)) == len(tokens), "Duplicate token")
    deployments = set()
    for d in b["deployments"]:
        fields(d, ("team_id", "deployment_id", "criticality", "windows"))
        matches(d["deployment_id"], ID)
        matches(d["team_id"], ID)
        require(d["deployment_id"] not in deployments and d["team_id"] in teams)
        deployments.add(d["deployment_id"])
        integer(d["criticality"], 1, 5)
        windows(d["windows"])


def bounds(eco, item):
    fields(item, ("introduced", "fixed"))
    lo, hi = item["introduced"], item["fixed"]
    lo = version(eco, lo) if lo is not None else None
    hi = version(eco, hi) if hi is not None else None
    require(lo is None or hi is None or lo < hi)
    return lo, hi


class ScanEdits(dict):
    """Validated text updates to an otherwise identical, previously accepted scan."""



def validate(op, b, legacy=False, stage=4, previous_scan=None, advisory_eco=None):
    inventory = None
    optional = () if legacy else ("ecosystem",)
    if op == "release" or (op == "yank" and not legacy):
        extended = stage >= 3 and not legacy and op == "release"
        fields(b, ("package", "version", "day"), optional + (("requires",) if extended else ()))
        matches(b["package"], PACKAGE)
        eco = ecosystem(b)
        version(eco, b["version"])
        if "requires" in b:
            reqs = b["requires"]
            require(type(reqs) is list and len(reqs) <= 10)
            names = {b["package"]}
            for item in reqs:
                fields(item, ("package", "range"))
                matches(item["package"], PACKAGE)
                require(item["package"] not in names, "Duplicate or self requirement")
                names.add(item["package"])
                bounds(eco, item["range"])
    elif op == "publish":
        fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), optional)
        eco = ecosystem(b)
        matches(b["package"], PACKAGE)
        matches(b["advisory_id"], ID)
        integer(b["severity"], 0, 100)
        integer(b["likelihood"], 0, 1000)
        require(type(b["ranges"]) is list and 1 <= len(b["ranges"]) <= 10)
        for r in b["ranges"]:
            bounds(eco, r)
    elif op == "amend" and stage >= 4:
        fields(b, ("day",), ("severity", "ranges"))
        require(len(b) > 1, "Specify an amendment")
        if "severity" in b:
            integer(b["severity"], 0, 100)
        if "ranges" in b:
            ranges = b["ranges"]
            require(type(ranges) is list and 1 <= len(ranges) <= 10)
            if advisory_eco is not None:
                for item in ranges:
                    bounds(advisory_eco, item)
            else:
                # Before publication there is no ecosystem to name. Bind the
                # path refusal when all ranges are valid for some one ecosystem.
                for eco in ECOSYSTEMS:
                    try:
                        for item in ranges:
                            bounds(eco, item)
                    except Problem:
                        continue
                    break
                else:
                    require(False, "Invalid amendment ranges")
    elif op == "withdraw" and stage >= 4:
        fields(b, ("day",))
    elif op == "accept" and stage >= 4:
        fields(b, ("deployment_id", "advisory_id", "day", "until"))
        matches(b["deployment_id"], ID)
        matches(b["advisory_id"], ID)
        integer(b["day"], 0)
        integer(b["until"], b["day"])
    elif op == "exploit":
        fields(b, ("day",), ("since",) if stage >= 4 else ())
        if "since" in b:
            integer(b["day"], 0)
            integer(b["since"], 0, b["day"])
    elif op == "scan":
        fields(b, ("day", "packages"))
        require(type(b["packages"]) is list)
        entries = b["packages"]
        inventory = {}
        if previous_scan is not None and len(entries) == len(previous_scan):
            # Previously accepted entries contain only strings. Equality proves all
            # their type/field checks; matching identities preserve request order.
            changed = [(p, old) for p, old in zip(entries, previous_scan) if p != old]
            if all(type(p) is dict and p.get("package") == old["package"]
                   and p.get("ecosystem", "plain") == old.get("ecosystem", "plain") for p, old in changed):
                inventory = ScanEdits()
                entries = [p for p, _ in changed]
        for p in entries:
            require(type(p) is dict and "package" in p and "version" in p
                    and (len(p) == 2 or (not legacy and len(p) == 3 and "ecosystem" in p)),
                    "Invalid package entry")
            eco, name, text = p.get("ecosystem", "plain"), p["package"], p["version"]
            require(type(eco) is str and type(name) is str and type(text) is str)
            pair = check_entry(eco, name, text)
            key = name if legacy else pair
            require(key not in inventory, "Duplicate package")
            inventory[key] = text
    elif op == "change":
        fields(b, ("day",), ("criticality", "windows"))
        require(len(b) > 1, "Specify a change")
        if "criticality" in b:
            integer(b["criticality"], 1, 5)
        if "windows" in b:
            windows(b["windows"])
    elif op == "token":
        fields(b, ("day", "token"), ("team_id", "role"))
        require(("role" in b) != ("team_id" in b))
        if "role" in b:
            require(b["role"] in ("scanner", "feed"))
        else:
            matches(b["team_id"], ID)
        token(b["token"])
    elif op == "freeze" and not legacy:
        fields(b, ("deployment_id", "from", "until", "day"))
        matches(b["deployment_id"], ID)
        integer(b["day"], 0)
        integer(b["from"], b["day"])
        integer(b["until"], b["from"])
    elif op == "plan":
        fields(b, ("day", "slots"))
        integer(b["slots"], 0, 1000)
    else:
        raise ValueError("Unknown mutation")
    integer(b["day"], 0)
    return inventory

def frame_metadata(raw):
    """Extract the canonical package array so repeated scans can share decoding."""
    if raw.startswith(b'["scanner",'):
        marker = b'"packages":['
        start = raw.find(marker)
        if start >= 0:
            start += len(marker)
            end = raw.find(b']', start)
            if end >= 0:
                # Package names and version text cannot contain brackets. If
                # the envelope or any entry is invalid, normal validation fails.
                envelope = raw[:start] + raw[end:]
                entry = journal_value(envelope)
                if (type(entry) is list and len(entry) >= 6 and entry[2] == "scan"
                        and type(entry[4]) is dict and entry[4].get("packages") == []):
                    return entry, envelope, raw[start:end]
    return journal_value(raw), raw, None


@lru_cache(maxsize=32768)
def journal_package(fragment, legacy):
    raw = b"{" + fragment + b"}"
    item = journal_value(raw)
    require(encode(item) == raw, "Noncanonical scan entry")
    validated = validate("scan", {"day": 0, "packages": [item]}, legacy=legacy)
    return next(iter(validated.items()))


def frame_inventory(raw, legacy, previous):
    if not raw:
        return {}, []
    require(raw.startswith(b"{") and raw.endswith(b"}"), "Invalid scan array")
    entries = raw[1:-1].split(b"},{")
    if previous is not None and len(previous) == len(entries):
        # The previous accepted scan already proved uniqueness and validated
        # identical entries. A reordered identity needs a complete replacement.
        edits = ScanEdits()
        for i, entry in enumerate(entries):
            old = previous[i]
            if entry == old:
                continue
            name, text = journal_package(entry, legacy)
            if name != journal_package(old, legacy)[0]:
                break
            edits[name] = text
        else:
            return edits, entries
    inventory = dict(journal_package(entry, legacy) for entry in entries)
    require(len(inventory) == len(entries), "Duplicate package")
    return inventory, entries


@lru_cache(maxsize=32768)
def encoded_package(name, text, legacy):
    if legacy:
        return encode({"package": name, "version": text})
    return encode({"ecosystem": name[0], "package": name[1], "version": text})


@lru_cache(maxsize=4096)
def deployment_header(did, team, criticality, windows):
    identity = {"deployment_id": did, "team_id": team, "criticality": criticality, "windows": windows}
    return b'{"deployment":' + encode(identity)[:-1] + b',"packages":['


class ScanReceipt:
    """Canonical response pieces, reused only for scans of the same inventory identities."""

    def __init__(self):
        self.indices = {}
        self.rows = []
        self.contents = b""

    def render(self, deployment, edits, legacy):
        if isinstance(edits, ScanEdits) and len(self.rows) == len(deployment.packages):
            names = edits.keys()
        else:
            names = sorted(deployment.packages)
            self.indices = {name: i for i, name in enumerate(names)}
            self.rows = [None] * len(names)
        for name in names:
            version = deployment.scan_text.get(name, deployment.packages[name])
            self.rows[self.indices[name]] = encoded_package(name, version, legacy)
        if names or not self.rows:
            self.contents = b','.join(self.rows)
        header = deployment_header(deployment.deployment_id, deployment.team_id, deployment.criticality,
                                   tuple(deployment.windows))
        return header + self.contents + b'],"last_scan_day":' + encode(deployment.last_scan_day) + b'}}'
