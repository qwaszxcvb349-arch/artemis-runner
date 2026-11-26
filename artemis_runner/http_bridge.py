"""Runner -> bot over signed HTTPS (used on GitHub Actions)."""
from __future__ import annotations

import os
import time

import httpx

from artemis.cloudws import protocol


class BotClient:
    def __init__(self, base_url: str, secret: str, client: httpx.Client | None = None):
        self.base, self.secret = base_url.rstrip("/"), secret
        self.http = client or httpx.Client(timeout=30, follow_redirects=False)

    def _req(self, method: str, path: str, body: bytes = b"", ctype="application/json"):
        h = protocol.sign(self.secret, method, path, body)
        if body:
            h["Content-Type"] = ctype
        r = self.http.request(method, self.base + path, content=body or None, headers=h)
        return r

    def post_json(self, path: str, obj: dict):
        import json
        return self._req("POST", path, json.dumps(obj, ensure_ascii=False).encode())

    def claim(self) -> dict | None:
        r = self._req("POST", "/cws/claim")
        r.raise_for_status()
        return r.json().get("job")

    def job_state(self, jid: str) -> dict:
        r = self._req("GET", f"/cws/job/{jid}")
        r.raise_for_status()
        return r.json()


class HttpBridge:
    """Same interface as LocalBridge, so Agent is unchanged."""

    def __init__(self, client: BotClient, job_id: str):
        self.c, self.job_id = client, job_id

    def report_step(self, i, res):
        shot = res.get("shot")
        if shot and os.path.isfile(shot):
            with open(shot, "rb") as f:
                self.c._req("POST", f"/cws/shot/{self.job_id}/{i}", f.read(), "image/jpeg")
        r = self.c.post_json("/cws/step", {"id": self.job_id, "i": i, "result": res})
        r.raise_for_status()

    def request_approval(self, i, what):
        r = self.c.post_json("/cws/approval", {"id": self.job_id, "i": i, "what": what})
        r.raise_for_status()

    def wait_decision(self, i, timeout, poll=2.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            st = self.c.job_state(self.job_id)
            if st["state"] == "running" and st.get("approved_index") == i:
                return True
            if st["state"] in ("cancelled", "failed", "blocked", "done"):
                return False
            time.sleep(poll)
        self.fail("approval timed out")
        return False

    def fail(self, msg, blocked=False):
        try:
            self.c.post_json("/cws/fail", {"id": self.job_id, "error": msg, "blocked": blocked})
        except httpx.HTTPError:
            pass
