"""Stage 1 wire types. Validate shape before consulting mutable fleet state."""
import json
import re
from functools import cache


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
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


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
COMPONENT = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}")


def matches(value, pattern):
    require(type(value) is str and pattern.fullmatch(value), "Invalid name or version")


def token(value):
    require(type(value) is str and value, "Expected a nonempty token")


def windows(value):
    require(type(value) is list and value, "Expected maintenance windows")
    for w in value:
        integer(w, 0, 6)
    require(len(set(value)) == len(value), "Duplicate maintenance window")


def version_number(version):
    major, minor, patch = map(int, version.split("."))
    return (major * 10**9 + minor) * 10**9 + patch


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


def validate(op, b):
    if op == "release":
        fields(b, ("package", "version", "day"))
        matches(b["package"], PACKAGE)
        matches(b["version"], VERSION)
    elif op == "publish":
        fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        matches(b["package"], PACKAGE)
        matches(b["advisory_id"], ID)
        integer(b["severity"], 0, 100)
        integer(b["likelihood"], 0, 1000)
        require(type(b["ranges"]) is list and 1 <= len(b["ranges"]) <= 10)
        for r in b["ranges"]:
            fields(r, ("introduced", "fixed"))
            lo, hi = r["introduced"], r["fixed"]
            for v in (lo, hi):
                if v is not None:
                    matches(v, VERSION)
            require(lo is None or hi is None or version_number(lo) < version_number(hi))
    elif op == "exploit":
        fields(b, ("day",))
    elif op == "scan":
        fields(b, ("day", "packages"))
        require(type(b["packages"]) is list)
        seen = set()
        for p in b["packages"]:
            fields(p, ("package", "version"))
            matches(p["package"], PACKAGE)
            matches(p["version"], VERSION)
            require(p["package"] not in seen, "Duplicate package")
            seen.add(p["package"])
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
    elif op == "plan":
        fields(b, ("day", "slots"))
        integer(b["slots"], 0, 1000)
    else:
        raise ValueError("Unknown mutation")
    integer(b["day"], 0)
