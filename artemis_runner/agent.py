"""Playwright browser agent. Executes a job's steps under the safety guard.

Every request the page makes (main frame, subresources, redirects) goes
through guard.check_url via route interception, so a public page cannot
reach the internal network. Downloads are disabled. Each step is classified
by guard.check_action using facts measured from the live DOM.
"""
from __future__ import annotations

import os
import time
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

from artemis.cloudws import guard

TEXT_LIMIT = 2000
FACTS_JS = """
(el) => ({
  target_type: (el.getAttribute('type') || el.tagName || '').toLowerCase(),
  target_name: [el.getAttribute('name'), el.id, el.getAttribute('autocomplete'),
                el.getAttribute('placeholder'), el.getAttribute('aria-label')].filter(Boolean).join(' '),
  target_text: (el.innerText || el.value || el.getAttribute('aria-label') || '').slice(0, 120)
})
"""
PAGE_JS = """
() => ({
  captcha: !!document.querySelector(
    'iframe[src*="recaptcha"],iframe[src*="hcaptcha"],iframe[src*="turnstile"],.g-recaptcha,.h-captcha,.cf-turnstile'),
  has_password: !!document.querySelector('input[type=password]')
})
"""


class Agent:
    def __init__(self, workdir: str, allow_private: bool = False, resolver=None,
                 chrome_path: str | None = None, record_video: bool = False,
                 approval_timeout: float = 600, poll: float = 1.0):
        self.workdir = workdir
        self.kw = {"allow_private": allow_private}
        if resolver:
            self.kw["resolver"] = resolver
        self.chrome_path = chrome_path or os.environ.get("CHROME_PATH") or None
        self.record_video = record_video
        self.approval_timeout = approval_timeout
        self.poll = poll
        self.blocked_requests: list[str] = []

    # request-level network guard ---------------------------------------
    def _route(self, route):
        url = route.request.url
        if url.startswith(("data:", "blob:", "about:")):
            return route.continue_()
        try:
            guard.check_url(url, **self.kw)
        except guard.Blocked:
            self.blocked_requests.append(url)
            return route.abort()
        # Chromium follows redirects inside the network stack without
        # re-entering this handler, so fetch without following and check
        # the Location ourselves; the browser then requests it (and routes it).
        try:
            resp = route.fetch(max_redirects=0)
        except Exception:
            return route.abort()
        if 300 <= resp.status < 400:
            loc = resp.headers.get("location")
            if loc:
                from urllib.parse import urljoin
                target = urljoin(url, loc)
                try:
                    guard.check_url(target, **self.kw)
                except guard.Blocked:
                    self.blocked_requests.append(target)
                    return route.abort()
        route.fulfill(response=resp)

    def run(self, job: dict, bridge) -> dict:
        """Run `job` (state running). bridge provides report_step(i, res),
        request_approval(i, what), wait_decision(i, timeout, poll) -> bool,
        fail(msg, blocked). Returns {"video": path|None}."""
        jdir = os.path.join(self.workdir, job["id"])
        os.makedirs(jdir, exist_ok=True)
        video_dir = os.path.join(jdir, "video")
        deadline = time.time() + guard.MAX_SECONDS
        video = None
        with sync_playwright() as p:
            launch = {"headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
            if self.chrome_path:
                launch["executable_path"] = self.chrome_path
            browser = p.chromium.launch(**launch)
            ctx_kw = {"accept_downloads": False, "viewport": {"width": 1280, "height": 800},
                      "service_workers": "block"}
            if self.record_video:
                ctx_kw.update(record_video_dir=video_dir,
                              record_video_size={"width": 1280, "height": 800})
            ctx = browser.new_context(**ctx_kw)
            ctx.route("**/*", self._route)
            page = ctx.new_page()
            page.set_default_timeout(8000)
            try:
                for i in range(job.get("cursor", 0), len(job["steps"])):
                    if time.time() > deadline:
                        bridge.fail("time limit reached", False)
                        break
                    step = job["steps"][i]
                    try:
                        res = self._step(page, step, i, jdir, bridge)
                    except guard.Blocked as b:
                        bridge.fail(f"{b.code}: {b.reason}", True)
                        break
                    except _Stop as s:
                        bridge.fail(str(s), False)
                        break
                    except Exception as e:  # playwright timeouts etc.
                        bridge.fail(f"step {i} failed: {type(e).__name__}", False)
                        break
                    bridge.report_step(i, res)
            finally:
                if self.record_video and page.video:
                    video = page.video.path()
                ctx.close()
                browser.close()
        return {"video": video if video and os.path.isfile(video) else None}

    # ---------------------------------------------------------------------
    def _facts(self, page, step) -> dict:
        facts = dict(page.evaluate(PAGE_JS))
        sel = step.get("selector")
        if sel and step["type"] in ("click", "type"):
            loc = page.locator(sel).first
            facts.update(loc.evaluate(FACTS_JS))
        elif step["type"] == "click" and step.get("text"):
            loc = page.get_by_text(step["text"], exact=False).first
            facts.update(loc.evaluate(FACTS_JS))
        return facts

    def _locator(self, page, step):
        if step.get("selector"):
            return page.locator(step["selector"]).first
        if step.get("text"):
            return page.get_by_text(step["text"], exact=False).first
        raise _Stop("step needs selector or text")

    def _step(self, page, step, i, jdir, bridge) -> dict:
        kind = step.get("type")
        if kind == "goto":
            guard.check_action(step, **self.kw)
            page.goto(step["url"], wait_until="domcontentloaded")
            guard.check_url(page.url, **self.kw)       # after redirects
            facts = page.evaluate(PAGE_JS)
            if facts["captcha"]:
                raise guard.Blocked("CAPTCHA detected; I do not solve or bypass it", "captcha")
            return self._snap(page, i, jdir, "goto")
        if kind not in guard.ALLOWED_ACTIONS:
            raise guard.Blocked(f"action '{kind}' is not allowed", "action")
        facts = self._facts(page, step)
        verdict = guard.check_action(step, facts, **self.kw)
        if verdict == "needs_approval":
            what = f"{kind}: {facts.get('target_text') or step.get('selector') or step.get('text')}"
            bridge.request_approval(i, what)
            if not bridge.wait_decision(i, self.approval_timeout, self.poll):
                raise _Stop("approval not granted")
        if kind == "click":
            self._locator(page, step).click()
            page.wait_for_load_state("domcontentloaded")
            guard.check_url(page.url, **self.kw)
            return self._snap(page, i, jdir, "click")
        if kind == "type":
            self._locator(page, step).fill(str(step.get("text", ""))[:500])
            return {"ok": True, "action": "type"}
        if kind == "scroll":
            page.mouse.wheel(0, max(-5000, min(5000, int(step.get("amount", 600)))))
            return {"ok": True, "action": "scroll"}
        if kind == "wait":
            page.wait_for_timeout(max(0, min(5000, int(step.get("ms", 1000)))))
            return {"ok": True, "action": "wait"}
        if kind == "back":
            page.go_back()
            guard.check_url(page.url, **self.kw)
            return self._snap(page, i, jdir, "back")
        if kind == "extract_text":
            sel = step.get("selector") or "body"
            txt = page.locator(sel).first.inner_text()[:TEXT_LIMIT]
            return {"ok": True, "action": "extract_text", "text": txt}
        if kind == "screenshot":
            return self._snap(page, i, jdir, "screenshot", full=bool(step.get("full")))
        raise _Stop("unhandled step")

    def _snap(self, page, i, jdir, action, full=False) -> dict:
        path = os.path.join(jdir, f"step_{i:02d}.jpg")
        page.screenshot(path=path, full_page=full, type="jpeg", quality=65)
        return {"ok": True, "action": action, "url": page.url,
                "title": page.title()[:120], "shot": path}


class _Stop(Exception):
    pass
