"""
test_rules.py
-------------
Basic unit tests for the rule engine. Run with:

    pytest tests/

These tests double as documentation of exactly what each rule is meant
to catch -- useful to skim before an interview to refresh your memory
on "what does rule X actually check for?".
"""

import sys
from pathlib import Path

# Allow `import rules` when running pytest from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rules import (
    Email,
    rule_brand_domain_mismatch,
    rule_lookalike_domain,
    rule_requests_sensitive_info,
    rule_sender_is_freemail,
    rule_suspicious_links,
    rule_urgency_language,
    rule_link_text_mismatch,
)


def test_brand_domain_mismatch_flags_unrelated_domain():
    # Claims to be HDFC Bank but sends from a domain with no relation to HDFC at all
    # (the "brand name present but as a typosquat" case is covered separately by
    # test_lookalike_domain_flags_typosquat).
    email = Email(
        sender="HDFC Bank <alerts@secure-payments-portal.com>",
        subject="HDFC Bank account update",
        body="Please verify your account.",
    )
    result = rule_brand_domain_mismatch(email)
    assert result.triggered


def test_brand_domain_mismatch_allows_real_domain():
    email = Email(
        sender="HDFC Bank <alerts@hdfcbank.com>",
        subject="Account update",
        body="Your statement is ready.",
    )
    result = rule_brand_domain_mismatch(email)
    assert not result.triggered


def test_freemail_sender_flagged_when_claiming_to_be_a_bank():
    email = Email(
        sender="ICICI Bank Support <icici.support@gmail.com>",
        subject="ICICI account alert",
        body="Please verify.",
    )
    result = rule_sender_is_freemail(email)
    assert result.triggered


def test_urgency_language_detects_pressure_tactics():
    email = Email(
        sender="",
        subject="URGENT: your account will be suspended",
        body="Act immediately, verify now within 24 hours or your account will be locked.",
    )
    result = rule_urgency_language(email)
    assert result.triggered
    assert result.score > 0


def test_urgency_language_ignores_normal_email():
    email = Email(sender="", subject="Your statement is ready", body="Thanks for banking with us.")
    result = rule_urgency_language(email)
    assert not result.triggered


def test_requests_sensitive_info_flags_direct_request():
    email = Email(sender="", subject="", body="Please enter your OTP and CVV to continue.")
    result = rule_requests_sensitive_info(email)
    assert result.triggered


def test_requests_sensitive_info_ignores_bank_disclaimer():
    email = Email(
        sender="",
        subject="",
        body="We will never ask you for your OTP, CVV, or PIN over email or phone.",
    )
    result = rule_requests_sensitive_info(email)
    assert not result.triggered, "Bank's own anti-phishing disclaimer should not be flagged"


def test_suspicious_links_flags_raw_ip():
    email = Email(sender="", subject="", body="", links=["http://192.168.1.5/login"])
    result = rule_suspicious_links(email)
    assert result.triggered


def test_suspicious_links_flags_url_shortener():
    email = Email(sender="", subject="", body="", links=["http://bit.ly/abc123"])
    result = rule_suspicious_links(email)
    assert result.triggered


def test_suspicious_links_ignores_normal_link():
    email = Email(sender="", subject="", body="", links=["https://www.hdfcbank.com/statements"])
    result = rule_suspicious_links(email)
    assert not result.triggered


def test_link_text_mismatch_detects_spoofed_link():
    email = Email(
        sender="",
        subject="",
        body="",
        display_link_pairs=[("www.hdfcbank.com", "http://hdfc-secure-verify.com/login")],
    )
    result = rule_link_text_mismatch(email)
    assert result.triggered


def test_link_text_mismatch_ignores_matching_link():
    email = Email(
        sender="",
        subject="",
        body="",
        display_link_pairs=[("www.hdfcbank.com", "https://www.hdfcbank.com/login")],
    )
    result = rule_link_text_mismatch(email)
    assert not result.triggered


def test_lookalike_domain_flags_typosquat():
    email = Email(sender="alerts@hdfc-secure-verify.com", subject="", body="")
    result = rule_lookalike_domain(email)
    assert result.triggered


def test_lookalike_domain_ignores_real_domain():
    email = Email(sender="alerts@hdfcbank.com", subject="", body="")
    result = rule_lookalike_domain(email)
    assert not result.triggered
