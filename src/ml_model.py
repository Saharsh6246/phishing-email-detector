"""
ml_model.py
-----------
A thin wrapper around a scikit-learn text classification pipeline
(TF-IDF + Multinomial Naive Bayes) for phishing email detection.

Why Naive Bayes?
    - It's the classic, easy-to-explain baseline for text/spam classification
      (this is literally how early spam filters like SpamAssassin's
      statistical component worked).
    - Fast to train on a small dataset, no GPU needed -- perfect for a
      beginner project and for explaining "how does the ML part work?"
      in an interview without hand-waving.

This module intentionally keeps the ML piece OPTIONAL and separate from
the rule engine (rules.py). The final verdict in detector.py combines
both signals, but you can run/explain/demo each independently.
"""

from __future__ import annotations

import pickle
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

MODEL_PATH = Path(__file__).resolve().parent.parent / "model.pkl"


def build_pipeline() -> Pipeline:
    """Creates a fresh, untrained TF-IDF + Naive Bayes pipeline."""
    return Pipeline([
        ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=1)),
        ("clf", MultinomialNB()),
    ])


def save_model(pipeline: Pipeline, path: Path = MODEL_PATH) -> None:
    with open(path, "wb") as f:
        pickle.dump(pipeline, f)


def load_model(path: Path = MODEL_PATH) -> Pipeline:
    if not path.exists():
        raise FileNotFoundError(
            f"No trained model found at {path}. Run `python src/train_model.py` first."
        )
    with open(path, "rb") as f:
        return pickle.load(f)


def predict(pipeline: Pipeline, text: str) -> tuple[str, float]:
    """
    Returns (predicted_label, phishing_probability).
    predicted_label is 'phishing' or 'legitimate'.
    """
    proba = pipeline.predict_proba([text])[0]
    classes = list(pipeline.classes_)
    phishing_idx = classes.index("phishing")
    phishing_prob = float(proba[phishing_idx])
    label = "phishing" if phishing_prob >= 0.5 else "legitimate"
    return label, phishing_prob
