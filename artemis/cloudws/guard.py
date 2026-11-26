"""Safety rules for the cloud browser. Pure functions, enforced on the
runner AND re-checked by the bot before a job is queued.

Blocked outright (never approvable): payments/purchases, credential entry and
login, CAPTCHA solving, school-platform automation, private/internal network.
Approvable (owner «وافق», one step at a time): clicks that may submit or
change state, file downloads are simply disabled.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

MAX_STEPS = 30
MAX_SECONDS = 300
ALLOWED_ACTIONS = {"goto", "click", "type", "scroll", "screenshot",
                   "extract_text", "wait", "back"}

# Hosts we never automate: school/learning platforms and payment providers.
DENY_HOST_SUFFIXES = (
    "moe.gov.eg", "ekb.eg", "edu.eg", "classroom.google.com", "edmodo.com",
    "blackboard.com", "moodle.org", "schoology.com", "canvas.instructure.com",
    "paypal.com", "stripe.com", "paymob.com", "fawry.com", "2checkout.com",
    "braintreegateway.com", "checkout.com",
)
PAYMENT_PATH = re.compile(r"/(checkout|payment|pay|billing|cart|order|purchase)(/|$|\?)", re.I)
BUY_WORDS = re.compile(
    r"(buy|purchase|pay\b|checkout|place order|add to cart|subscribe|donate|"
    r"اشتري|شراء|ادفع|دفع|اطلب|اشترك|تبرع|أضف للسلة|اضف للسلة)", re.I)
AUTH_WORDS = re.compile(
    r"(log ?in|sign ?in|sign ?up|register|password|2fa|verification code|"
    r"تسجيل الدخول|دخول|حساب جديد|كلمة السر|كلمه السر|رمز التحقق)", re.I)
SENSITIVE_FIELD = re.compile(
    r"(pass(word)?|pwd|otp|cvv|cvc|card|iban|ssn|token|secret|"
    r"باسورد|كلمة|رقم البطاقة|كارت)", re.I)
APPROVAL_WORDS = re.compile(
    r"(submit|send|post|delete|remove|confirm|save|publish|download|"
    r"ارسل|أرسل|ابعت|احذف|امسح|تأكيد|احفظ|انشر|حمل|تحميل)", re.I)


class Blocked(Exception):
    def __init__(self, reason: str, code: str):
        super().__init__(reason)
        self.reason, self.code = reason, code


def _host_denied(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in DENY_HOST_SUFFIXES)


def check_url(url: str, allow_private: bool = False, resolver=None) -> str:
    """Return a normalized safe URL or raise Blocked."""
    url = str(url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        raise Blocked("only http/https links", "scheme")
    u = urlparse(url)
    if not u.hostname or u.username or u.password:
        raise Blocked("bad link", "scheme")
    if _host_denied(u.hostname):
        raise Blocked("this site is not allowed (school platform or payments)", "denied_host")
    if PAYMENT_PATH.search(u.path or ""):
        raise Blocked("payment pages are not allowed", "payment")
    if not allow_private:
        resolve = resolver or (lambda h: [i[4][0] for i in socket.getaddrinfo(h, None)])
        try:
            ips = resolve(u.hostname)
        except OSError:
            raise Blocked("host does not resolve", "dns") from None
        for raw in ips:
            ip = ipaddress.ip_address(raw)
            if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                    or ip.is_multicast or ip.is_unspecified):
                raise Blocked("private/internal network is not allowed", "private_net")
    return url


def check_action(action: dict, page: dict | None = None, **kw) -> str:
    """Classify one step: returns "ok" or "needs_approval"; raises Blocked.

    `page` carries facts the browser measured: {"captcha": bool,
    "has_password": bool, "target_text": str, "target_type": str,
    "target_name": str}."""
    page = page or {}
    kind = action.get("type")
    if kind not in ALLOWED_ACTIONS:
        raise Blocked(f"action '{kind}' is not allowed", "action")
    if page.get("captcha"):
        raise Blocked("CAPTCHA detected; I do not solve or bypass it", "captcha")
    if kind == "goto":
        check_url(action.get("url", ""), **kw)
        return "ok"
    if kind == "type":
        text = str(action.get("text", ""))
        meta = " ".join(str(page.get(k, "")) for k in ("target_type", "target_name", "target_text"))
        if page.get("target_type") == "password" or SENSITIVE_FIELD.search(meta):
            raise Blocked("I never type passwords, codes or card data", "credentials")
        if len(text) > 500:
            raise Blocked("text too long", "limits")
        return "ok"
    if kind == "click":
        label = str(page.get("target_text", "")) + " " + str(action.get("target", ""))
        if BUY_WORDS.search(label):
            raise Blocked("purchases and payments are not allowed", "payment")
        if AUTH_WORDS.search(label) and page.get("has_password", True):
            raise Blocked("logging in is not allowed", "auth")
        if (page.get("target_type") in ("submit",) or APPROVAL_WORDS.search(label)):
            return "needs_approval"
        return "ok"
    return "ok"


def check_plan(steps: list[dict], **kw) -> None:
    """Static pre-check before queueing: size and every goto URL."""
    if not isinstance(steps, list) or not steps:
        raise Blocked("empty plan", "limits")
    if len(steps) > MAX_STEPS:
        raise Blocked(f"max {MAX_STEPS} steps", "limits")
    for s in steps:
        if not isinstance(s, dict):
            raise Blocked("bad step", "action")
        check_action(s, **kw)
