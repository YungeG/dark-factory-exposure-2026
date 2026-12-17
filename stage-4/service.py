import base64
import binascii
from bisect import bisect_right
import hashlib
import hmac
import os
import sqlite3
import struct
import subprocess
import sys
import threading
import tempfile
import traceback
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from contract import (Problem, ScanReceipt, decode, encode, fields, frame_inventory, frame_metadata,
                      journal_value, require, validate, validate_read_body, validate_reset)
from fleet import Fleet
from signing import Signer, verify_proof


ROLES = {
    "freeze": ("ops", "team"), "accept": ("ops", "team"), "yank": ("feed",),
    "amend": ("feed",), "withdraw": ("feed",),
    "release": ("feed",), "publish": ("feed",), "exploit": ("feed",),
    "scan": ("scanner",), "change": ("ops",), "token": ("ops",), "plan": ("ops",),
    "deployment": ("ops", "team"), "exposures": ("ops", "team"),
    "advisory": ("ops",), "summary": ("ops",),
}
POSTS = {"acceptances": "accept", "freezes": "freeze", "yanks": "yank", "releases": "release", "advisories": "publish", "tokens": "token", "plans": "plan"}
CHILDREN = {("advisories", "amendments"): "amend", ("advisories", "withdrawal"): "withdraw",
            ("advisories", "exploited"): "exploit", ("deployments", "scans"): "scan",
            ("deployments", "changes"): "change"}
LEGACY_FORMAT = "exposure.stage-1.journal.v1"
STAGE2_FORMAT = "exposure.stage-2.journal.v1"
STAGE3_FORMAT = "exposure.stage-3.journal.v1"
FORMAT = "exposure.stage-4.journal.v1"
FORMATS = (LEGACY_FORMAT, STAGE2_FORMAT, STAGE3_FORMAT, FORMAT)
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


def validate_mutation(fleet, op, ident, body, missing_advisory=False):
    advisory = fleet.advisories.get(ident) if op == "amend" and not missing_advisory else None
    eco = advisory.record["ecosystem"] if advisory is not None else None
    return validate(op, body, legacy=fleet.legacy, stage=fleet.stage, advisory_eco=eco)


def attempt(fleet, op, ident, body, recorded_plan=None, path_error=None, caller=None, inventory=None, plan_revision=2):
    if path_error is not None:
        return path_error.status, path_error.body
    try:
        return fleet.mutate(op, ident, body, recorded_plan, caller=caller, inventory=inventory,
                            plan_revision=plan_revision)
    except Problem as e:
        return e.status, e.body


class NativeOrderReplay:
    """Verify revision-one decisions when its journal omitted process restarts and imports."""

    def __init__(self):
        self.cuts = {0}
        self.previous_plan = 0
        self.can_import_prefix = True

    def check(self, fleet, body, outcome, seq):
        # A restart rebuilt every deployment via full scans (cut zero). An
        # import at a single global journal position used incremental validation
        # up to that position. Later live scans with changed contents supersede
        # that order on their own deployment. Equal scans preserve it.
        changes = sorted({d.order_changed_at for d in fleet.deployments.values()
                          if d.restored_order is not None})
        cuts = self.cuts | {0}
        if self.can_import_prefix:
            cuts.add(self.previous_plan)
            cuts.add(seq)
            cuts.update(mark for mark in changes if mark >= self.previous_plan)
        # Two cuts between consecutive changes produce the same fleet. They
        # remain indistinguishable as future scans supersede either order.
        representatives = {bisect_right(changes, cut): cut for cut in sorted(cuts)}
        matches = set()
        for depth, cut in representatives.items():
            upgrades = fleet.plan_upgrades(body["day"], body["slots"], 1, restored_through=cut)
            expected = {"day": body["day"], "slots": body["slots"], "upgrades": upgrades}
            if encode({"plan": expected}) == outcome:
                matches.add(depth)
        require(matches, "Inconsistent historical plan")
        self.cuts = {representatives[depth] for depth in matches}
        self.previous_plan = seq
        # The old import checked all previous plans against its fully
        # reconstructed state. A prefix it rejected could only be restarted.
        self.can_import_prefix &= len(changes) in matches


class Service:
    def __init__(self, filename):
        self.signer = Signer.local()
        self.lock = threading.Lock()
        self.import_lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, entry BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS imported_export (digest TEXT PRIMARY KEY, proof BLOB)")
        frames = (entry for entry, in self.db.execute("SELECT entry FROM events ORDER BY seq"))
        self.fleet, self.keys = self.rebuild(frames, verify=False)

    @staticmethod
    def rebuild(frames, verify, max_stage=4, authenticated=False, prefix_length=0, history=True):
        fleet = Fleet()
        keys = {}
        previous_wire = {}
        scan_receipts = {}
        native_orders = NativeOrderReplay()
        current_plans = False
        # This image signs the complete archive only after committing each event
        # or verifying it on import. A foreign signer always gets full validation.
        trusted_native = authenticated
        for seq, frame in enumerate(frames, 1):
            check = verify and seq > prefix_length and not trusted_native
            if seq == prefix_length + 1:
                fleet.projection_only = not check
                fleet.separate_scan_receipts = check
            if check:
                decoder = zlib.decompressobj()
                raw = decoder.decompress(frame)
                require(decoder.eof and not decoder.unused_data)
            else:
                raw = zlib.decompress(frame)
            metadata, separator, outcome = raw.partition(b"\n")
            entry, envelope, scan_bytes = frame_metadata(metadata)
            require(type(entry) is list)
            if check:
                require(encode(entry) == envelope, "Noncanonical journal metadata")
            if seq == 1:
                require(not separator and entry and entry[0] == "reset")
                require(len(entry) in (2, 3))
                stage = 1 if len(entry) == 2 else entry[2]
                require(type(stage) is int and (stage == 1 if len(entry) == 2 else 2 <= stage <= max_stage))
                if verify:
                    validate_reset(entry[1])
                fleet = Fleet(entry[1], legacy=stage == 1, stage=stage)
                check = verify and seq > prefix_length and not trusted_native
                fleet.projection_only = not check
                fleet.separate_scan_receipts = not fleet.projection_only
                if not history and stage < 4:
                    fleet.track_history = False
                continue
            require(len(entry) in (6, 7, 8))
            stage = 1 if len(entry) == 6 else entry[6]
            require(type(stage) is int and (stage == 1 if len(entry) == 6 else 2 <= stage <= max_stage))
            require(stage >= fleet.stage, "Invalid journal stage sequence")
            if stage != fleet.stage:
                fleet.promote(stage)
                check = verify and seq > prefix_length and not trusted_native
                fleet.projection_only = not check
                fleet.separate_scan_receipts = not fleet.projection_only
                if not history and stage < 4:
                    fleet.track_history = False
                previous_wire.clear()
                scan_receipts.clear()
                native_orders.previous_plan = seq - 1
            caller, key, op, ident, body, status = entry[:6]
            revision = 1
            if len(entry) == 8:
                require(stage >= 3 and op == "plan" and type(entry[7]) is int and entry[7] == 2)
                revision = 2
                current_plans = True
                fleet.replay_sequence = None
            elif stage >= 3 and op == "plan":
                require(stage == 3 and not current_plans, "Invalid plan revision sequence")
            require(separator and type(status) is int)
            old_plan = op == "plan" and stage == 3 and revision == 1 and status == 201
            # Revision-one decisions share one sequence of possible restore positions.
            # Keep that sequence on the final projection even for an independently
            # checked prefix. Other prefix outcomes have already been assigned a verifier.
            if verify and not trusted_native and op == "scan" and not current_plans:
                fleet.replay_sequence = seq
            entries = None
            # Delta scan fragments describe a transition from the visible inventory.
            # A late request changes historical inventory and needs all its entries.
            late_scan = op == "scan" and stage == 4 and body["day"] < fleet.day
            previous = previous_wire.get(ident) if scan_bytes is not None and not late_scan else None
            if check or (verify and seq <= prefix_length and old_plan):
                require(op in ROLES and caller in fleet.active and caller.split("/", 1)[0] in ROLES[op])
                require(type(key) is str and 1 <= len(key) <= 200 and (caller, key) not in keys)
                if op in ("scan", "change", "exploit", "amend", "withdraw"):
                    require(type(ident) is str)
                else:
                    require(ident is None)
                path_error = fleet.path_refusal(caller, op, ident)
                inventory = validate_mutation(fleet, op, ident, body)
                if scan_bytes is not None:
                    inventory, entries = frame_inventory(scan_bytes, stage == 1, previous)
                if old_plan and body["day"] >= fleet.day and body["day"] not in fleet.planned:
                    native_orders.check(fleet, body, outcome, seq)
                issued = {} if old_plan else None
                expected_status, expected = attempt(fleet, op, ident, body, issued, path_error, caller,
                                                    inventory, plan_revision=revision)
                require(expected_status == status, "Inconsistent journal status")
                if op == "scan" and status == 200:
                    receipt = scan_receipts.get(ident)
                    if receipt is None:
                        receipt = scan_receipts[ident] = ScanReceipt()
                    require(receipt.render(fleet.deployments[ident], inventory, fleet.legacy) == outcome,
                            "Inconsistent scan response")
                elif not old_plan:
                    require(encode(expected) == outcome, "Inconsistent journal outcome")
            elif status < 300:
                saved = {} if op == "plan" else None
                inventory = None
                if scan_bytes is not None:
                    inventory, entries = frame_inventory(scan_bytes, stage == 1, previous)
                elif op == "scan":
                    inventory = validate_mutation(fleet, op, ident, body)
                attempt(fleet, op, ident, body, saved, caller=caller, inventory=inventory)
            if op == "scan" and status == 200:
                if not late_scan or fleet.deployments[ident].last_scan_day == body["day"]:
                    previous_wire[ident] = entries
            keys[caller, key] = seq
        fleet.promote(4)
        fleet.projection_only = False
        fleet.separate_scan_receipts = False
        fleet.replay_sequence = None
        return fleet, keys

    def export(self):
        buffer = bytearray()
        for entry, in self.db.execute("SELECT entry FROM events ORDER BY seq"):
            buffer.extend(SIZE.pack(len(entry)))
            buffer.extend(entry)
        digest = hashlib.sha256(buffer).digest()
        doc = {"format": FORMAT, "journal": base64.b64encode(buffer).decode("ascii"), "sha256": digest.hex()}
        previous = self.db.execute("SELECT proof FROM imported_export WHERE digest=?", (digest.hex(),)).fetchone()
        if previous is not None:
            if previous[0] is not None:
                doc["proof"] = journal_value(previous[0])
        elif self.signer is not None:
            doc["proof"] = self.signer.proof(digest)
        return doc

    def restore(self, doc):
        fields(doc, ("format", "journal", "sha256"), ("proof",))
        require(doc["format"] in FORMATS and type(doc["journal"]) is str and type(doc["sha256"]) is str)
        try:
            raw = base64.b64decode(doc["journal"], validate=True)
            digest = hashlib.sha256(raw).digest()
            require(hmac.compare_digest(digest.hex(), doc["sha256"]))
            authenticated = False
            if "proof" in doc:
                require(doc["format"] in (STAGE3_FORMAT, FORMAT))
                verify_proof(doc["proof"], digest, doc["format"])
                authenticated = (doc["format"] == FORMAT and self.signer is not None
                                 and self.signer.public == doc["proof"]["public_key"])
            frames = []
            view = memoryview(raw)
            offset = 0
            while offset < len(raw):
                length, = SIZE.unpack_from(raw, offset)
                offset += SIZE.size
                require(0 < length <= len(raw) - offset)
                frames.append(view[offset:offset + length])
                offset += length
            max_stage = FORMATS.index(doc["format"]) + 1
            if not authenticated and len(frames) >= 6000:
                # Validate two contiguous ranges. The final projection reads the
                # prefix as committed events while its peer independently checks
                # their semantics. Only the prefix is projected twice.
                split = len(frames) * 3 // 5
                with tempfile.TemporaryFile() as archive:
                    end = sum(SIZE.size + len(frame) for frame in frames[:split])
                    archive.write(view[:end])
                    archive.seek(0)
                    with subprocess.Popen([sys.executable, str(Path(__file__).with_name("server.py")), "--verify-prefix", str(max_stage)],
                                          stdin=archive, stdout=subprocess.DEVNULL) as worker:
                        try:
                            fleet, keys = self.rebuild(frames, True, max_stage, prefix_length=split)
                            require(worker.wait() == 0, "Invalid journal prefix")
                        finally:
                            if worker.poll() is None:
                                worker.kill()
            else:
                fleet, keys = self.rebuild(frames, True, max_stage, authenticated=authenticated)
        except (Problem, ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError,
                zlib.error, binascii.Error, struct.error, RecursionError):
            raise Problem(422, "validation_failed", "Invalid exposure journal") from None
        with self.lock:
            receipt = None
            if doc["format"] == FORMAT:
                receipt = (digest.hex(), encode(doc["proof"]) if "proof" in doc else None)
            self.replace(frames, fleet, keys, receipt)

    def replace(self, frames, fleet, keys, receipt=None):
        with self.db:
            self.db.execute("DELETE FROM imported_export")
            if receipt is not None:
                self.db.execute("INSERT INTO imported_export VALUES (?,?)", receipt)
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events(entry) VALUES (?)", ((frame,) for frame in frames))
        self.fleet, self.keys = fleet, keys

    def completed(self, caller, key):
        seq = self.keys.get((caller, key))
        if seq is None:
            return None
        row, = self.db.execute("SELECT entry FROM events WHERE seq=?", (seq,)).fetchone()
        metadata, result = zlib.decompress(row).split(b"\n", 1)
        _, _, op, ident, body, status = journal_value(metadata)[:6]
        return (op, ident, body), status, result

    def dispatch(self, method, url, headers, raw):
        path = unquote(url.path)
        if method == "GET" and path == "/dashboard":
            validate_read_body(raw)
            return 200, DASHBOARD
        if method == "GET" and path == "/health":
            validate_read_body(raw)
            return 200, {"status": "ok", "ready": True}
        if method == "POST" and path == "/_test/import":
            with self.import_lock:
                self.restore(decode(raw))
            return 204, None
        with self.lock:
            if method == "POST" and path == "/_test/reset":
                body = decode(raw)
                validate_reset(body)
                self.replace([zlib.compress(encode(["reset", body, 4]), 1)], Fleet(body, stage=4), {})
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
                    day = f.read_day(query)
                    result = f.summary(day, f.read_known(query, day))
                validate_read_body(raw)
                return 200, result
            # A missing resource still binds an unused key when the request is well formed.
            try:
                body = decode(raw)
                key = header_text(headers.get("Idempotency-Key", ""))
                prior = self.completed(caller, key)
                request = (op, ident, body)
                # A missing advisory may have since been published in a different
                # ecosystem. Its exact original refusal keeps its validation context.
                missing_advisory = op == "amend" and prior and prior[:2] == (request, 404)
                inventory = validate_mutation(f, op, ident, body, missing_advisory)
                require(1 <= len(key) <= 200 and len(headers.get_all("Idempotency-Key")) == 1,
                        "Expected one idempotency key of 1 to 200 characters")
            except Problem:
                if path_error is not None:
                    raise path_error
                raise
            if prior:
                if path_error is not None:
                    raise path_error
                if prior[0] != request:
                    raise Problem(409, "idempotency_key_reuse")
                return prior[1], prior[2]
            # Readers share this lock. If commit fails after changing the projection, restart
            # from the durable log before making the projection visible to any caller.
            try:
                status, result = attempt(f, op, ident, body, path_error=path_error, caller=caller, inventory=inventory)
                payload = encode(result)
                entry = [caller, key, op, ident, body, status, 4]
                if op == "plan":
                    entry.append(2)
                metadata = encode(entry)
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


def input_frames(stream):
    while header := stream.read(SIZE.size):
        length, = SIZE.unpack(header)
        yield stream.read(length)


def main():
    import gc
    # Dense recovery retains historical state while discarding many temporary
    # records. Amortize heap sweeps over a larger batch of those allocations.
    gc.set_threshold(50_000, 20, 20)
    sys.set_int_max_str_digits(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-prefix":
        try:
            Service.rebuild(input_frames(sys.stdin.buffer), True, int(sys.argv[2]), history=False)
        except Exception:
            sys.exit(1)
        sys.exit(0)
    data = Path(os.environ.get("DATA_DIR", "/data"))
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    service = Service(data / "exposure.sqlite3")
    server = Server(("0.0.0.0", int(os.environ.get("PORT", 8080))), Handler)
    server.service = service
    server.serve_forever()


if __name__ == "__main__":
    main()
