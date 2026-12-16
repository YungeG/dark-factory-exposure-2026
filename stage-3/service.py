import base64
import binascii
import hashlib
import hmac
import os
import sqlite3
import struct
import sys
import threading
import traceback
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from contract import Problem, decode, encode, fields, journal_value, require, validate, validate_read_body, validate_reset
from fleet import Fleet


ROLES = {
    "freeze": ("ops", "team"), "yank": ("feed",),
    "release": ("feed",), "publish": ("feed",), "exploit": ("feed",),
    "scan": ("scanner",), "change": ("ops",), "token": ("ops",), "plan": ("ops",),
    "deployment": ("ops", "team"), "exposures": ("ops", "team"),
    "advisory": ("ops",), "summary": ("ops",),
}
POSTS = {"freezes": "freeze", "yanks": "yank", "releases": "release", "advisories": "publish", "tokens": "token", "plans": "plan"}
CHILDREN = {("advisories", "exploited"): "exploit", ("deployments", "scans"): "scan",
            ("deployments", "changes"): "change"}
LEGACY_FORMAT = "exposure.stage-1.journal.v1"
STAGE2_FORMAT = "exposure.stage-2.journal.v1"
FORMAT = "exposure.stage-3.journal.v1"
FORMATS = (LEGACY_FORMAT, STAGE2_FORMAT, FORMAT)
DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()
SIZE = struct.Struct(">I")


def header_text(value):
    # http.server exposes the original header octets through ISO-8859-1.
    if value.isascii():
        return value
    try:
        return value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return value


def route(method, path):
    parts = path.split("/")[1:]
    if method == "POST":
        if len(parts) == 1 and parts[0] in POSTS:
            return POSTS[parts[0]], None
        if len(parts) == 3 and (parts[0], parts[2]) in CHILDREN:
            return CHILDREN[parts[0], parts[2]], parts[1]
    if method == "GET":
        if len(parts) == 1 and parts[0] in ("summary", "exposures"):
            return parts[0], None
        if len(parts) == 2 and parts[0] in ("advisories", "deployments"):
            return ("advisory" if parts[0] == "advisories" else "deployment"), parts[1]
    return None, None


def attempt(fleet, op, ident, body, recorded_plan=None, path_error=None, caller=None, inventory=None):
    if path_error is not None:
        return path_error.status, path_error.body
    try:
        return fleet.mutate(op, ident, body, recorded_plan, caller=caller, inventory=inventory)
    except Problem as e:
        return e.status, e.body


class Service:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, entry BLOB NOT NULL)")
        frames = (entry for entry, in self.db.execute("SELECT entry FROM events ORDER BY seq"))
        self.fleet, self.keys = self.rebuild(frames, verify=False)

    @staticmethod
    def rebuild(frames, verify, max_stage=3):
        fleet = Fleet()
        keys = {}
        last_scans = {}
        for seq, frame in enumerate(frames, 1):
            if verify:
                decoder = zlib.decompressobj()
                raw = decoder.decompress(frame)
                require(decoder.eof and not decoder.unused_data)
            else:
                raw = zlib.decompress(frame)
            metadata, separator, outcome = raw.partition(b"\n")
            entry = journal_value(metadata)
            require(type(entry) is list)
            if verify:
                require(encode(entry) == metadata, "Noncanonical journal metadata")
            if seq == 1:
                require(not separator and entry and entry[0] == "reset")
                require(len(entry) in (2, 3))
                stage = 1 if len(entry) == 2 else entry[2]
                require(type(stage) is int and (stage == 1 if len(entry) == 2 else 2 <= stage <= max_stage))
                if verify:
                    validate_reset(entry[1])
                fleet = Fleet(entry[1], legacy=stage == 1, stage=stage)
                continue
            require(len(entry) in (6, 7))
            stage = 1 if len(entry) == 6 else entry[6]
            require(type(stage) is int and (stage == 1 if len(entry) == 6 else 2 <= stage <= max_stage))
            require(stage >= fleet.stage, "Invalid journal stage sequence")
            if stage != fleet.stage:
                fleet.promote(stage)
                last_scans.clear()
            caller, key, op, ident, body, status = entry[:6]
            require(separator and type(status) is int)
            if verify:
                require(op in ROLES and caller in fleet.active and caller.split("/", 1)[0] in ROLES[op])
                require(type(key) is str and 1 <= len(key) <= 200 and (caller, key) not in keys)
                if op in ("scan", "change", "exploit"):
                    require(type(ident) is str)
                else:
                    require(ident is None)
                path_error = fleet.path_refusal(caller, op, ident)
                previous = last_scans.get(ident) if op == "scan" else None
                inventory = validate(op, body, legacy=stage == 1, stage=stage, previous_scan=previous)
                expected_status, expected = attempt(fleet, op, ident, body, path_error=path_error, caller=caller, inventory=inventory)
                require(expected_status == status and encode(expected) == outcome, "Inconsistent journal outcome")
                if op == "scan" and status == 200:
                    last_scans[ident] = body["packages"]
            elif status < 300:
                plan = journal_value(outcome) if op == "plan" else None
                attempt(fleet, op, ident, body, plan, caller=caller)
            keys[caller, key] = seq
        fleet.promote()
        return fleet, keys

    def export(self):
        buffer = bytearray()
        for entry, in self.db.execute("SELECT entry FROM events ORDER BY seq"):
            buffer.extend(SIZE.pack(len(entry)))
            buffer.extend(entry)
        return {"format": FORMAT, "journal": base64.b64encode(buffer).decode("ascii"),
                "sha256": hashlib.sha256(buffer).hexdigest()}

    def restore(self, doc):
        fields(doc, ("format", "journal", "sha256"))
        require(doc["format"] in FORMATS and type(doc["journal"]) is str and type(doc["sha256"]) is str)
        try:
            raw = base64.b64decode(doc["journal"], validate=True)
            require(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), doc["sha256"]))
            frames = []
            offset = 0
            while offset < len(raw):
                length, = SIZE.unpack_from(raw, offset)
                offset += SIZE.size
                require(0 < length <= len(raw) - offset)
                frames.append(raw[offset:offset + length])
                offset += length
            fleet, keys = self.rebuild(frames, verify=True, max_stage=FORMATS.index(doc["format"]) + 1)
        except (Problem, ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError,
                zlib.error, binascii.Error, struct.error, RecursionError):
            raise Problem(422, "validation_failed", "Invalid exposure journal") from None
        with self.lock:
            self.replace(frames, fleet, keys)

    def replace(self, frames, fleet, keys):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events(entry) VALUES (?)", ((frame,) for frame in frames))
        self.fleet, self.keys = fleet, keys

    def dispatch(self, method, url, headers, raw):
        path = unquote(url.path)
        if method == "GET" and path == "/dashboard":
            validate_read_body(raw)
            return 200, DASHBOARD
        if method == "GET" and path == "/health":
            validate_read_body(raw)
            return 200, {"status": "ok", "ready": True}
        if method == "POST" and path == "/_test/import":
            self.restore(decode(raw))
            return 204, None
        with self.lock:
            if method == "POST" and path == "/_test/reset":
                body = decode(raw)
                validate_reset(body)
                self.replace([zlib.compress(encode(["reset", body, 3]), 1)], Fleet(body), {})
                return 204, None
            if method == "GET" and path == "/_test/export":
                validate_read_body(raw)
                return 200, self.export()
            op, ident = route(method, path)
            auth = header_text(headers.get("Authorization", ""))
            bearer = auth[7:] if auth[:7].lower() == "bearer " else None
            f = self.fleet
            if op is None:
                if not path.startswith("/_test/") and f.tokens.get(bearer) is None:
                    raise Problem(401, "unauthenticated")
                raise Problem(404, "not_found")
            caller = f.authorize(bearer, ROLES[op])
            path_error = f.path_refusal(caller, op, ident)
            if method == "GET":
                if path_error is not None:
                    raise path_error
                query = parse_qs(url.query, keep_blank_values=True)
                if op == "advisory":
                    result = {"advisory": f.advisories[ident].record.copy()}
                elif op == "deployment":
                    result = {"deployment": f.deployments[ident].at(f.read_day(query)).record()}
                elif op == "exposures":
                    result = f.exposures(caller, query)
                else:
                    result = f.summary(f.read_day(query))
                validate_read_body(raw)
                return 200, result
            # A missing resource still binds an unused key when the request is well formed.
            try:
                body = decode(raw)
                inventory = validate(op, body)
                key = header_text(headers.get("Idempotency-Key", ""))
                require(1 <= len(key) <= 200 and len(headers.get_all("Idempotency-Key")) == 1,
                        "Expected one idempotency key of 1 to 200 characters")
            except Problem:
                if path_error is not None:
                    raise path_error
                raise
            seq = self.keys.get((caller, key))
            if seq is not None:
                if path_error is not None:
                    raise path_error
                row, = self.db.execute("SELECT entry FROM events WHERE seq=?", (seq,)).fetchone()
                metadata, result = zlib.decompress(row).split(b"\n", 1)
                _, _, old_op, old_id, old_body, status = journal_value(metadata)[:6]
                if (op, ident, body) != (old_op, old_id, old_body):
                    raise Problem(409, "idempotency_key_reuse")
                return status, result
            # Readers share this lock. If commit fails after changing the projection, restart
            # from the durable log before making the projection visible to any caller.
            try:
                status, result = attempt(f, op, ident, body, path_error=path_error, caller=caller, inventory=inventory)
                payload = encode(result)
                metadata = encode([caller, key, op, ident, body, status, 3])
                frame = zlib.compress(metadata + b"\n" + payload, 1)
                with self.db:
                    seq = self.db.execute("INSERT INTO events(entry) VALUES (?)", (frame,)).lastrowid
                self.keys[caller, key] = seq
                return status, payload
            except BaseException:
                traceback.print_exc()
                os._exit(1)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = bytearray()
            while True:
                line = self.rfile.readline(8192)
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size < 0:
                    raise ValueError()
                if size == 0:
                    while self.rfile.readline(8192) not in (b"\r\n", b""):
                        pass
                    return bytes(chunks)
                chunk = self.rfile.read(size)
                if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                    raise ValueError()
                chunks.extend(chunk)
        size = int(self.headers.get("Content-Length", "0"))
        if size < 0:
            raise ValueError()
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ValueError()
        return raw

    def serve(self):
        try:
            try:
                raw = self.body()
            except ValueError:
                self.close_connection = True
                raw = None
            status, result = self.server.service.dispatch(self.command, urlsplit(self.path), self.headers, raw)
        except Problem as e:
            status, result = e.status, e.body
        except Exception:
            traceback.print_exc()
            status, result = 500, {"error": {"code": "internal_error", "message": "Internal error"}}
        if isinstance(result, bytes):
            payload = result
        else:
            payload = encode(result) if result is not None else b""
        try:
            self.send_response(status)
            if payload:
                self.send_header("Content-Type", "text/html; charset=utf-8" if result is DASHBOARD else "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_POST = serve

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)
    data = Path(os.environ.get("DATA_DIR", "/data"))
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    service = Service(data / "exposure.sqlite3")
    server = Server(("0.0.0.0", int(os.environ.get("PORT", 8080))), Handler)
    server.service = service
    server.serve_forever()
