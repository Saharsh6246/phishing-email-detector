"""
rules.py
--------
A collection of small, independent, EXPLAINABLE heuristics for spotting
phishing emails that impersonate banks / financial institutions.

Design philosophy:
    Each rule is a plain function that takes an Email object and returns
    a RuleResult (score contribution + human-readable reason). Keeping
    every rule separate and explainable means you can always answer the
    question "WHY did the tool flag this email?" -- which matters a lot
    more in a security interview than a black-box "99% phishing" number.

    The scores are summed by detector.py to produce a final verdict.
    Positive score = more suspicious. Nothing here is machine-learned;
    it's the kind of static/heuristic analysis a SOC analyst or email
    gateway (e.g. Proofpoint, Mimecast) does at the first layer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Email:
    """A minimal representation of an email we can reason about."""
    sender: str            # e.g. "HDFC Bank Alerts <alerts@hdfc-secure-verify.com>"
    subject: str
    body: str              # plain text or the visible text of an HTML email
    links: list[str] = field(default_factory=list)   # raw URLs found in the body
    display_link_pairs: list[tuple[str, str]] = field(default_factory=list)
    # display_link_pairs: [(text_shown_to_user, actual_href), ...]
    # e.g. [("www.hdfcbank.com", "http://192.168.1.5/login")]


@dataclass
class RuleResult:
    rule_name: str
    triggered: bool
    score: float            # contribution to the overall suspicion score
    reason: str              # human-readable explanation, shown in the report


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

# A short list of well-known Indian + global banking/finance brands that
# phishing emails commonly impersonate. Extend this list freely.
KNOWN_FINANCE_BRANDS = {
    "hdfc", "icici", "sbi", "axis", "kotak", "paytm", "phonepe", "rbi",
    "paypal", "chase", "citibank", "wellsfargo", "americanexpress", "amex",
    "visa", "mastercard", "razorpay", "yesbank", "idfc",
}

URGENCY_PHRASES = [
    r"account.{0,15}(suspend|lock|block|deactivat|freez|close)",
    r"verify.{0,15}(immediately|now|within|urgent)",
    r"unusual (login|activity|access)",
    r"act (now|immediately|fast)",
    r"final (notice|warning|reminder)",
    r"within\s+\d{1,2}\s*(hours?|days?)",
    r"click.{0,10}here.{0,10}(immediately|now|to avoid)",
    r"failure to (comply|verify|respond)",
    r"your (account|card|access) (has been|will be) (limited|restricted|suspended)",
]

# Generic free-mail / consumer domains that a real bank would never use
# to send official account correspondence from.
FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com",
    "protonmail.com", "aol.com", "icloud.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly",
}

IP_URL_PATTERN = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}")

SENSITIVE_REQUEST_PATTERN = re.compile(
    r"(otp|one[- ]time password|cvv|pin\b|net ?banking password|full card number|"
    r"aadhaar|social security number|ssn)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_domain(address_or_url: str) -> str:
    """Best-effort extraction of a bare domain from an email address or URL."""
    address_or_url = address_or_url.strip().lower()
    if "@" in address_or_url and "://" not in address_or_url:
        # looks like an email address, possibly "Display Name <addr@domain>"
        match = re.search(r"<?([\w.\-+]+@[\w.\-]+)>?", address_or_url)
        if match:
            return match.group(1).split("@")[-1]
        return address_or_url.split("@")[-1]
    parsed = urlparse(address_or_url if "://" in address_or_url else f"//{address_or_url}")
    return parsed.netloc or address_or_url


def _mentions_known_brand(text: str) -> str | None:
    text_lower = text.lower()
    for brand in KNOWN_FINANCE_BRANDS:
        if brand in text_lower:
            return brand
    return None


# ---------------------------------------------------------------------------
# Individual rules
# ---------------------------------------------------------------------------

def rule_brand_domain_mismatch(email: Email) -> RuleResult:
    """
    If the email CLAIMS to be from a known bank/finance brand (in the
    display name, subject, or body) but the sender's actual domain does not
    contain that brand name, that's a classic impersonation red flag.
    """
    sender_domain = _extract_domain(email.sender)
    claimed_brand = _mentions_known_brand(email.sender) or _mentions_known_brand(email.subject)

    if claimed_brand and claimed_brand not in sender_domain:
        return RuleResult(
            rule_name="brand_domain_mismatch",
            triggered=True,
            score=4.0,
            reason=(
                f"Email claims to be from '{claimed_brand.upper()}' but the sending "
                f"domain is '{sender_domain}', which does not belong to that brand."
            ),
        )
    return RuleResult("brand_domain_mismatch", False, 0.0, "Sender domain matches claimed brand (or no brand claimed).")


def rule_sender_is_freemail(email: Email) -> RuleResult:
    """A 'bank' emailing from Gmail/Yahoo/etc. is almost always fake."""
    sender_domain = _extract_domain(email.sender)
    claimed_brand = _mentions_known_brand(email.sender) or _mentions_known_brand(email.subject)
    if claimed_brand and sender_domain in FREE_MAIL_DOMAINS:
        return RuleResult(
            "sender_is_freemail",
            True,
            4.0,
            f"Claims to represent '{claimed_brand.upper()}' but was sent from a free "
            f"consumer email domain ('{sender_domain}'), which banks never use for official mail.",
        )
    return RuleResult("sender_is_freemail", False, 0.0, "Sender is not a free-mail domain, or no brand claimed.")


def rule_urgency_language(email: Email) -> RuleResult:
    """Phishing relies on urgency/fear to short-circuit careful thinking."""
    text = f"{email.subject}\n{email.body}".lower()
    hits = [p for p in URGENCY_PHRASES if re.search(p, text)]
    if hits:
        return RuleResult(
            "urgency_language",
            True,
            min(3.0, 1.0 * len(hits)),
            f"Detected {len(hits)} urgency/pressure phrase(s) typical of social engineering "
            f"(e.g. 'account will be suspended', 'verify immediately').",
        )
    return RuleResult("urgency_language", False, 0.0, "No urgency/pressure language detected.")


NEGATION_WORDS = re.compile(
    r"\b(never|won'?t|will not|don'?t|do not|n'?t ask|without (providing|sharing|entering)|"
    r"not (ask|request|require))\b",
    re.IGNORECASE,
)


def rule_requests_sensitive_info(email: Email) -> RuleResult:
    """
    Legitimate banks never ask you to email/enter your OTP, CVV, or full PIN.
    NOTE: real bank emails often say the OPPOSITE, e.g. "we will never ask
    for your OTP" -- that's a security disclaimer, not a request. We split
    on sentences and only flag a sentence that mentions sensitive data
    WITHOUT a nearby negation, so we don't punish banks for their own
    anti-phishing warnings.
    """
    text = f"{email.subject}. {email.body}"
    sentences = re.split(r"(?<=[.!?])\s+", text)
    for sentence in sentences:
        if SENSITIVE_REQUEST_PATTERN.search(sentence) and not NEGATION_WORDS.search(sentence):
            return RuleResult(
                "requests_sensitive_info",
                True,
                4.0,
                "Email asks the recipient to provide highly sensitive data (OTP / CVV / PIN / "
                "full card or ID number) -- legitimate financial institutions never request this by email. "
                f"Flagged sentence: \"{sentence.strip()}\"",
            )
    return RuleResult("requests_sensitive_info", False, 0.0, "No request for sensitive credentials detected.")


def rule_suspicious_links(email: Email) -> RuleResult:
    """Flags raw-IP links and known URL-shortener services used to hide the real destination."""
    reasons = []
    score = 0.0
    for link in email.links:
        if IP_URL_PATTERN.match(link):
            reasons.append(f"raw IP address link ({link})")
            score += 3.0
        domain = _extract_domain(link)
        if domain in URL_SHORTENERS:
            reasons.append(f"URL shortener ({domain}) hiding the real destination")
            score += 2.0
    if reasons:
        return RuleResult("suspicious_links", True, min(score, 5.0), "; ".join(reasons))
    return RuleResult("suspicious_links", False, 0.0, "No raw-IP or shortener links found.")


def rule_link_text_mismatch(email: Email) -> RuleResult:
    """
    The oldest trick in the book: a link that DISPLAYS as
    'www.hdfcbank.com' but actually points to 'hdfc-secure-verify.ru'.
    """
    for display_text, href in email.display_link_pairs:
        display_domain = _extract_domain(display_text)
        href_domain = _extract_domain(href)
        if display_domain and href_domain and display_domain not in href_domain and href_domain not in display_domain:
            return RuleResult(
                "link_text_mismatch",
                True,
                5.0,
                f"Link text shows '{display_text}' but actually points to '{href}' -- "
                f"the visible domain and real destination do not match.",
            )
    return RuleResult("link_text_mismatch", False, 0.0, "No link text/destination mismatches found.")


def rule_lookalike_domain(email: Email) -> RuleResult:
    """
    Catches typosquats / lookalikes such as 'hdfc-secure-verify.com',
    'hdfcbank-login.net', or 'hdfcbnk.com' that contain a brand name but
    with extra words, hyphens, or a misspelling -- a strong signal even
    when the brand name IS technically present in the domain.
    """
    sender_domain = _extract_domain(email.sender)
    for brand in KNOWN_FINANCE_BRANDS:
        if brand in sender_domain:
            # crude but effective: legit brand domains are short, e.g. "hdfcbank.com".
            # Anything with extra hyphenated words around the brand is suspicious.
            core = re.sub(r"\.\w+$", "", sender_domain)  # strip TLD
            if "-" in core or len(core) > len(brand) + 8:
                return RuleResult(
                    "lookalike_domain",
                    True,
                    3.5,
                    f"Sender domain '{sender_domain}' contains the brand name '{brand}' but with "
                    f"extra words/hyphens -- a common typosquatting pattern (e.g. 'hdfc-secure-verify.com').",
                )
    return RuleResult("lookalike_domain", False, 0.0, "No lookalike/typosquat domain pattern detected.")


ALL_RULES = [
    rule_brand_domain_mismatch,
    rule_sender_is_freemail,
    rule_urgency_language,
    rule_requests_sensitive_info,
    rule_suspicious_links,
    rule_link_text_mismatch,
    rule_lookalike_domain,
]


def run_all_rules(email: Email) -> list[RuleResult]:
    return [rule(email) for rule in ALL_RULES]
