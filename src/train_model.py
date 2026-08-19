"""
train_model.py
---------------
Trains the TF-IDF + Naive Bayes phishing classifier on data/sample_emails.csv
and saves it to model.pkl at the project root.

Run:
    python src/generate_dataset.py      # only needed once, or to regenerate
    python src/train_model.py
"""

import csv
from pathlib import Path

from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from ml_model import build_pipeline, save_model

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_emails.csv"


def load_dataset(path: Path = DATA_PATH):
    texts, labels = [], []
    with path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(row["label"])
    return texts, labels


def main():
    if not DATA_PATH.exists():
        raise SystemExit(
            f"Dataset not found at {DATA_PATH}. Run `python src/generate_dataset.py` first."
        )

    texts, labels = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, random_state=42, stratify=labels
    )

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    predictions = pipeline.predict(X_test)
    print(f"Test accuracy: {accuracy_score(y_test, predictions):.2%}\n")
    print(classification_report(y_test, predictions))

    save_model(pipeline)
    print(f"Model saved to model.pkl")


if __name__ == "__main__":
    main()
