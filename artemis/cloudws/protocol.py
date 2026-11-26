"""HMAC-signed requests between the runner and the bot (both directions).

signature = HMAC-SHA256(secret, METHOD \n path \n ts \n nonce \n sha256(body))
Verifier rejects: wrong signature, timestamp outside WINDOW seconds, and a
nonce seen before (replay). Constant-time comparison.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time

WINDOW = 60


def _msg(method, path, ts, nonce, body: bytes) -> bytes:
    return "\n".join([method.upper(), path, str(ts), nonce,
                      hashlib.sha256(body).hexdigest()]).encode()


def sign(secret: str, method: str, path: str, body: bytes = b"",
         ts: int | None = None, nonce: str | None = None) -> dict:
    ts = int(ts if ts is not None else time.time())
    nonce = nonce or secrets.token_hex(12)
    sig = hmac.new(secret.encode(), _msg(method, path, ts, nonce, body),
                   hashlib.sha256).hexdigest()
    return {"X-Artemis-Ts": str(ts), "X-Artemis-Nonce": nonce, "X-Artemis-Sig": sig}


class VerifyError(Exception):
    pass


def verify(secret: str, method: str, path: str, body: bytes, headers: dict,
           store=None, now: float | None = None) -> None:
    """Raise VerifyError unless the request is authentic and fresh. `store`
    (bridge KV with setnx) records nonces; without it replay is not checked."""
    if not secret:
        raise VerifyError("no secret configured")
    h = {k.lower(): v for k, v in headers.items()}
    try:
        ts = int(h["x-artemis-ts"])
        nonce, sig = h["x-artemis-nonce"], h["x-artemis-sig"]
    except (KeyError, ValueError):
        raise VerifyError("missing headers") from None
    if abs((now or time.time()) - ts) > WINDOW:
        raise VerifyError("stale timestamp")
    want = hmac.new(secret.encode(), _msg(method, path, ts, nonce, body),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, sig):
        raise VerifyError("bad signature")
    if store is not None and not _claim(store, f"rn:{nonce}"):
        raise VerifyError("replayed nonce")


def _claim(store, key: str) -> bool:
    """Atomic on Redis (setnx). The local SQLite store has no setnx, so it
    falls back to check-then-set, fine for single-process local runs."""
    if hasattr(store, "setnx"):
        return store.setnx(key, "1", ttl=WINDOW * 3)
    if store.get(key):
        return False
    store.set(key, "1", ttl=WINDOW * 3)
    return True
