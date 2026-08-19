"""
generate_dataset.py
--------------------
Builds data/sample_emails.csv: a small, LABELED, finance/banking-themed
dataset used to train the optional ML classifier (src/train_model.py).

Why a generated dataset instead of downloading one?
    Keeps this project fully self-contained and reproducible with zero
    external downloads or API keys -- you can hand this repo to anyone
    and `python src/generate_dataset.py && python src/train_model.py`
    just works. For a stronger model later, swap this out for a larger
    real-world dataset (e.g. the Kaggle "Phishing Email Detection" or
    "Nazario Phishing Corpus" datasets) -- see README.md "Next steps".

Run:
    python src/generate_dataset.py
"""

import csv
import itertools
import random
from pathlib import Path

random.seed(42)

BRANDS = ["HDFC Bank", "ICICI Bank", "SBI", "Axis Bank", "Kotak Mahindra Bank",
          "Paytm Payments Bank", "PhonePe", "Yes Bank", "IDFC FIRST Bank"]

FAKE_DOMAINS = ["hdfc-secure-verify.com", "icici-alert-center.net", "sbi-kyc-update.com",
                "axisbank-loginhelp.info", "kotak-account-team.co", "paytm-rewardclaim.com",
                "phonepe-cashback-offer.net", "yesbank-verification.org", "idfc-secureaccess.com"]

REAL_DOMAINS = {
    "HDFC Bank": "hdfcbank.com", "ICICI Bank": "icicibank.com", "SBI": "sbi.co.in",
    "Axis Bank": "axisbank.com", "Kotak Mahindra Bank": "kotak.com",
    "Paytm Payments Bank": "paytmbank.com", "PhonePe": "phonepe.com",
    "Yes Bank": "yesbank.in", "IDFC FIRST Bank": "idfcfirstbank.com",
}

PHISHING_SUBJECTS = [
    "URGENT: Your {brand} account will be suspended within 24 hours",
    "Action Required: Verify your {brand} account immediately",
    "Security Alert - Unusual login activity detected on your {brand} account",
    "Final Notice: Update your KYC to avoid account suspension",
    "Your {brand} card has been temporarily blocked",
    "Congratulations! You have won a cashback reward from {brand}",
    "{brand}: Your account access will be restricted, verify now",
]

PHISHING_BODIES = [
    "Dear Customer, we have detected unusual activity on your {brand} account. "
    "To avoid permanent suspension, please verify your details immediately by clicking the link below. "
    "Failure to respond within 24 hours will result in your account being locked. "
    "Click here to verify: {link}",

    "Dear Valued Customer, your {brand} net banking password will expire today. "
    "Please click the link below and enter your net banking password, OTP and CVV to continue "
    "using our services without interruption. {link}",

    "Dear User, as part of mandatory RBI KYC compliance, your {brand} account requires immediate "
    "re-verification. Click here now and enter your Aadhaar number and PIN to avoid deactivation: {link}",

    "ALERT: We noticed a login attempt from a new device on your {brand} account. "
    "If this was not you, verify your identity immediately using the secure link below, or your "
    "account will be suspended within 24 hours. {link}",

    "Congratulations! Your {brand} account is eligible for a special cashback reward of Rs. 5000. "
    "Claim now before the offer expires by entering your card number and CVV here: {link}",
]

LEGIT_SUBJECTS = [
    "Your {brand} account statement for the month is ready",
    "Transaction alert: Rs. {amount} debited from your {brand} account",
    "{brand}: Your monthly e-statement is now available",
    "Welcome to {brand} Net Banking",
    "Your {brand} credit card payment was successful",
    "Reminder: Your {brand} credit card bill is due soon",
    "{brand} - Thank you for banking with us",
]

LEGIT_BODIES = [
    "Dear Customer, this is to inform you that a transaction of Rs. {amount} was made on your "
    "{brand} account ending in {last4} on {date}. If you did not authorize this transaction, "
    "please call our customer care number listed on the back of your card or visit your nearest branch.",

    "Dear Customer, your monthly account statement is now available for download in the "
    "'Statements' section of your net banking portal at www.{domain}. As always, we will never "
    "ask you for your PIN, OTP, or password over email or phone.",

    "Dear Customer, thank you for your recent credit card payment of Rs. {amount}. Your payment "
    "has been received and processed successfully. Your updated balance is available on our mobile app.",

    "Dear Customer, this is a reminder that your credit card payment of Rs. {amount} is due on {date}. "
    "You can pay via net banking, UPI, or auto-debit. For any queries, please reach out through our "
    "official app or visit www.{domain}.",

    "Dear Customer, welcome to {brand} Net Banking. You can now manage your accounts, view "
    "statements, and pay bills securely online. For your safety, we will never ask for your "
    "password or OTP via email.",
]


def make_link(fake_domain: str) -> str:
    paths = ["verify-account", "secure-login", "kyc-update", "claim-reward", "confirm-identity"]
    return f"http://{fake_domain}/{random.choice(paths)}"


def build_phishing_rows(n: int):
    rows = []
    for _ in range(n):
        brand = random.choice(BRANDS)
        fake_domain = random.choice(FAKE_DOMAINS)
        subject = random.choice(PHISHING_SUBJECTS).format(brand=brand)
        body = random.choice(PHISHING_BODIES).format(brand=brand, link=make_link(fake_domain))
        rows.append({"text": f"{subject}. {body}", "label": "phishing"})
    return rows


def build_legit_rows(n: int):
    rows = []
    for _ in range(n):
        brand = random.choice(BRANDS)
        domain = REAL_DOMAINS[brand]
        fmt_kwargs = dict(
            brand=brand,
            amount=random.choice([499, 1200, 2599, 799, 15000, 3200]),
            last4=random.randint(1000, 9999),
            date=random.choice(["03-Aug-2026", "10-Aug-2026", "15-Aug-2026"]),
            domain=domain,
        )
        subject = random.choice(LEGIT_SUBJECTS).format(**fmt_kwargs)
        body = random.choice(LEGIT_BODIES).format(**fmt_kwargs)
        rows.append({"text": f"{subject}. {body}", "label": "legitimate"})
    return rows


def main():
    n_each = 60
    rows = build_phishing_rows(n_each) + build_legit_rows(n_each)
    random.shuffle(rows)

    out_path = Path(__file__).resolve().parent.parent / "data" / "sample_emails.csv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows to {out_path}")


if __name__ == "__main__":
    main()
