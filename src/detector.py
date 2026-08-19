"""
detector.py
-----------
Command-line entry point. Combines the explainable rule engine (rules.py)
with the optional ML classifier (ml_model.py) to produce a final verdict
on whether an email is a phishing attempt.

Usage:
    # Analyze a structured example file
    python src/detector.py examples/phishing_example.txt

    # Analyze a legitimate example for comparison
    python src/detector.py examples/legitimate_example.txt

    # Paste raw text directly (rules only, no sender/link analysis possible)
    python src/detector.py --text "Dear customer, verify your account now..."

    # Skip the ML model (rules-only mode, no need to train first)
    python src/detector.py examples/phishing_example.txt --no-ml

Scoring model:
    - Each triggered rule contributes points to a `rule_score`.
    - If a trained ML model (model.pkl) is available, its phishing
      probability is scaled into a `ml_score` out of 5.
    - final_score = rule_score + ml_score
    - final_score >= 6   -> PHISHING
    - 3 <= score < 6      -> SUSPICIOUS (manual review recommended)
    - score < 3            -> LIKELY LEGITIMATE

    These thresholds are deliberately simple and tunable -- see README.md
    for how you'd calibrate them properly (ROC curve / precision-recall
    trade-off) if this were a real production tool.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from email_parser import parse_email_file, parse_plain_text
from rules import run_all_rules

PHISHING_THRESHOLD = 6.0
SUSPICIOUS_THRESHOLD = 3.0


def get_ml_score(email_text: str) -> tuple[float | None, float | None]:
    """Returns (ml_score_out_of_5, raw_phishing_probability), or (None, None) if no model."""
    try:
        from ml_model import load_model, predict
        pipeline = load_model()
    except FileNotFoundError:
        return None, None

    _, phishing_prob = predict(pipeline, email_text)
    return phishing_prob * 5.0, phishing_prob


def analyze(email, use_ml: bool = True) -> dict:
    rule_results = run_all_rules(email)
    rule_score = sum(r.score for r in rule_results if r.triggered)

    ml_score, ml_prob = (None, None)
    if use_ml:
        ml_score, ml_prob = get_ml_score(f"{email.subject}\n{email.body}")

    final_score = rule_score + (ml_score or 0.0)

    if final_score >= PHISHING_THRESHOLD:
        verdict = "PHISHING"
    elif final_score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS - manual review recommended"
    else:
        verdict = "LIKELY LEGITIMATE"

    return {
        "rule_results": rule_results,
        "rule_score": rule_score,
        "ml_score": ml_score,
        "ml_prob": ml_prob,
        "final_score": final_score,
        "verdict": verdict,
    }


def print_report(email, result: dict) -> None:
    print("=" * 70)
    print(f"FROM:    {email.sender or '(not provided)'}")
    print(f"SUBJECT: {email.subject or '(not provided)'}")
    print("-" * 70)
    print("RULE ENGINE FINDINGS:")
    triggered = [r for r in result["rule_results"] if r.triggered]
    if triggered:
        for r in triggered:
            print(f"  [+{r.score:.1f}] {r.rule_name}: {r.reason}")
    else:
        print("  (no rules triggered)")
    print(f"  Rule subtotal: {result['rule_score']:.1f}")
    print("-" * 70)
    if result["ml_score"] is not None:
        print(f"ML CLASSIFIER: phishing probability = {result['ml_prob']:.1%} "
              f"(contributes +{result['ml_score']:.1f} to score)")
    else:
        print("ML CLASSIFIER: not used (no model.pkl found -- run train_model.py, "
              "or this run used --no-ml)")
    print("-" * 70)
    print(f"FINAL SCORE: {result['final_score']:.1f} / 10 (approx.)")
    print(f"VERDICT: {result['verdict']}")
    print("=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Phishing email detector for finance/banking emails.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("file", nargs="?", help="Path to a structured .txt email file (see examples/)")
    group.add_argument("--text", help="Raw email text to analyze directly")
    parser.add_argument("--no-ml", action="store_true", help="Skip the ML classifier, rules only")
    args = parser.parse_args()

    if args.text:
        email = parse_plain_text(args.text)
    else:
        path = Path(args.file)
        if not path.exists():
            print(f"Error: file not found: {path}", file=sys.stderr)
            sys.exit(1)
        email = parse_email_file(path)

    result = analyze(email, use_ml=not args.no_ml)
    print_report(email, result)


if __name__ == "__main__":
    main()
