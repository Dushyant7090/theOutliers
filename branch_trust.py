"""Local root CA, branch directory and authenticated key provisioning."""
import base64
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import hmac
import json
import os
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import jsonify, request

BRANCHES = {"scranton": "Scranton HQ", "stamford": "Stamford", "nashua": "Nashua", "utica": "Utica"}


def encode(data):
    return base64.b64encode(data).decode()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def private(key):
    return encode(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))


def load_master(path):
    if not path.exists():
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(secrets.token_bytes(32))
    return path.read_bytes()


class Registry:
    def __init__(self, journal):
        self.connect = journal.workflow.connect
        key_path = journal.path.with_suffix(".ca-key")
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS trusted_branches (
                    branch_id TEXT PRIMARY KEY, certificate TEXT NOT NULL, wrapped_keys BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS branch_nonces (nonce TEXT PRIMARY KEY, received REAL);
            """)
            existing = db.execute("SELECT count(*) FROM trusted_branches").fetchone()[0]
            if existing and not key_path.exists():
                raise RuntimeError("Restore the original FTO CA keystore before starting.")
            master = load_master(key_path)
            self.root = ed25519.Ed25519PrivateKey.from_private_bytes(hmac.digest(master, b"ca", "sha256"))
            self.storage = AESGCM(hmac.digest(master, b"branch-storage", "sha256"))
            for identifier, name in BRANCHES.items():
                if self.lookup(db, identifier):
                    continue
                exchange = x25519.X25519PrivateKey.generate()
                signing = ed25519.Ed25519PrivateKey.generate()
                pub = exchange.public_key().public_bytes_raw()
                sign_pub = signing.public_key().public_bytes_raw()
                cert = dict(branch_id=identifier, branch_name=name, public_key=encode(pub),
                            signing_key=encode(sign_pub), fingerprint=sha256(pub + sign_pub).hexdigest())
                self.issue(cert, "active")
                iv = secrets.token_bytes(12)
                keys = canonical(dict(exchange=private(exchange), signing=private(signing)))
                sealed = iv + self.storage.encrypt(iv, keys, identifier.encode())
                db.execute("INSERT INTO trusted_branches VALUES(?,?,?)", (identifier, json.dumps(cert), sealed))

    def issue(self, cert, status):
        now = datetime.now(UTC)
        cert.pop("ca_signature", None)
        cert.update(status=status, issued_at=now.isoformat(), expires_at=(now + timedelta(days=365)).isoformat())
        cert["ca_signature"] = encode(self.root.sign(canonical(cert)))

    def lookup(self, db, identifier):
        row = db.execute("SELECT certificate FROM trusted_branches WHERE branch_id=?", (identifier,)).fetchone()
        return json.loads(row[0]) if row else None

    def valid(self, db, cert):
        if not isinstance(cert, dict) or not isinstance(cert.get("branch_id"), str):
            return False
        if cert != self.lookup(db, cert["branch_id"]) or cert["status"] != "active":
            return False
        payload = cert.copy()
        try:
            signature = base64.b64decode(payload.pop("ca_signature"), validate=True)
            self.root.public_key().verify(signature, canonical(payload))
            return datetime.fromisoformat(cert["issued_at"]) <= datetime.now(UTC) < datetime.fromisoformat(cert["expires_at"])
        except (InvalidSignature, ValueError, KeyError, TypeError):
            return False

    def provision(self, db, branch, client_key):
        # The browser holds the only copy of the ephemeral unwrapping key.
        peer = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(client_key, validate=True))
        ephemeral = x25519.X25519PrivateKey.generate()
        iv = secrets.token_bytes(12)
        key = HKDF(hashes.SHA256(), 32, iv, b"fto-provision-v1").derive(ephemeral.exchange(peer))
        sealed = db.execute("SELECT wrapped_keys FROM trusted_branches WHERE branch_id=?", (branch,)).fetchone()[0]
        raw = self.storage.decrypt(sealed[:12], sealed[12:], branch.encode())
        return dict(public_key=encode(ephemeral.public_key().public_bytes_raw()), iv=encode(iv),
                    wrapped=encode(AESGCM(key).encrypt(iv, raw, branch.encode())))

    def directory(self):
        with closing(self.connect()) as db:
            stats = db.execute("""SELECT json_extract(payload,'$.metadata.sender_branch'),
                sum(json_extract(payload,'$.event_type')='branch_message_sent'),
                sum(json_extract(payload,'$.event_type')='branch_file_sent')
                FROM portal_events WHERE json_extract(payload,'$.event_type') IN ('branch_message_sent','branch_file_sent')
                GROUP BY 1""")
            counts = {branch: (messages, files) for branch, messages, files in stats}
            branches = []
            for branch in BRANCHES:
                cert = self.lookup(db, branch)
                messages, files = counts.get(branch, (0, 0))
                branches.append(dict(**cert, verified=self.valid(db, cert), messages=messages, files=files))
        return dict(branches=branches, root_key=encode(self.root.public_key().public_bytes_raw()))


def register_branches(api, monitor, secret):
    registry = Registry(monitor.journal)

    @api.before_request
    def signed_service():
        if not request.path.startswith("/api/branches"):
            return
        stamp = request.headers.get("X-FTO-Time", "")
        nonce = request.headers.get("X-FTO-Nonce", "")
        data = "\n".join([request.method, request.path, stamp, nonce, sha256(request.get_data()).hexdigest()])
        expected = hmac.digest(secret.encode(), data.encode(), "sha256").hex()
        if (not secret or request.headers.get("Origin") or len(nonce) != 32 or len(stamp) != 13
                or not stamp.isascii() or not stamp.isdecimal() or abs(time.time() - int(stamp)/1000) > 60
                or not hmac.compare_digest(expected.encode(), request.headers.get("X-FTO-Signature", "").encode())):
            return jsonify(error="Untrusted Branch"), 403
        with closing(registry.connect()) as db, db:
            db.execute("DELETE FROM branch_nonces WHERE received<?", (time.time() - 180,))
            if not db.execute("INSERT OR IGNORE INTO branch_nonces VALUES (?,?)", (nonce, time.time())).rowcount:
                return jsonify(error="Replayed request"), 403

    @api.get("/api/branches")
    @api.get("/api/live/branches")
    def branches():
        return jsonify(registry.directory())

    @api.post("/api/branches/verify")
    def verify_branch():
        body = request.get_json(silent=True)
        with closing(registry.connect()) as db:
            if not isinstance(body, dict) or not registry.valid(db, body.get("certificate")):
                return jsonify(error="Untrusted Branch"), 403
            recipient = body.get("recipient_branch")
            if recipient is not None and (not isinstance(recipient, str) or
                                          not registry.valid(db, registry.lookup(db, recipient))):
                return jsonify(error="Untrusted Branch"), 403
            if "client_key" in body:
                return jsonify(registry.provision(db, body["certificate"]["branch_id"], body["client_key"]))
            return jsonify(verified=True)

    @api.post("/api/branches/<branch>/<action>")
    @api.post("/api/live/branches/<branch>/<action>")
    def set_trust(branch, action):
        if branch not in BRANCHES or action not in {"revoke", "reinstate"}:
            return jsonify(error="Unknown branch or operation"), 404
        with monitor.control_lock:
            with closing(registry.connect()) as db, db:
                cert = registry.lookup(db, branch)
                registry.issue(cert, "revoked" if action == "revoke" else "active")
                db.execute("UPDATE trusted_branches SET certificate=? WHERE branch_id=?", (json.dumps(cert), branch))
            # Persist the decision before notification. All sends also require online verification.
            notice = dict(branch_id=branch, status=cert["status"], timestamp=int(time.time()*1000),
                          nonce=secrets.token_hex(16))
            notice["signature"] = hmac.digest(secret.encode(), canonical(notice), "sha256").hex()
            monitor.portal.call("branch-trust", notice)
        return jsonify(cert)
