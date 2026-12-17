from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from simulator.email_messages import email_csv_path


MODEL_VERSION = 1


class EmailTextClassifier(ABC):
    """Extensible text-classification interface allowing future transformer/deep-learning backends."""

    @abstractmethod
    def score_texts(self, subjects: list[str], bodies: list[str]) -> list[float]:
        """Return a suspicious-content score in [0, 1] for each email subject and body pair."""


def _combine_text(subject, body) -> str:
    subj = str(subject) if isinstance(subject, str) else ""
    text = str(body) if isinstance(body, str) else ""
    combined = f"{subj.strip()}\n{text.strip()}".strip()
    return combined


@dataclass
class TfidfLogisticClassifier(EmailTextClassifier):
    vectorizer: TfidfVectorizer
    classifier: LogisticRegression
    trained_at: str
    training_samples: int
    positive_samples: int
    training_message_ids: frozenset[str]
    model_type: str = "tfidf_logistic_regression"
    version: int = MODEL_VERSION

    def score_texts(self, subjects: list[str], bodies: list[str]) -> list[float]:
        if len(subjects) != len(bodies):
            raise ValueError("Subjects and bodies lists must have the same length.")
        if not subjects:
            return []
        texts = [_combine_text(s, b) for s, b in zip(subjects, bodies)]
        scores = []
        non_empty_indices = [idx for idx, txt in enumerate(texts) if txt]
        probs = {}
        if non_empty_indices:
            matrix = self.vectorizer.transform([texts[idx] for idx in non_empty_indices])
            predicted = self.classifier.predict_proba(matrix)[:, 1]
            for idx, prob in zip(non_empty_indices, predicted):
                probs[idx] = float(prob)
        for idx in range(len(texts)):
            # Empty or malformed content receives a safe neutral score without failing.
            scores.append(probs.get(idx, 0.0))
        return scores


def train_text_classifier(messages: list[dict], labels_df: pd.DataFrame) -> TfidfLogisticClassifier:
    """Fit TF-IDF + LogisticRegression strictly on training email subjects and bodies."""
    if not messages:
        raise ValueError("Training dataset contains no email messages.")
    if labels_df.empty:
        raise ValueError("Training labels are empty; labeled phishing examples are required to fit the classifier.")
    phishing_ids = set(labels_df.loc[labels_df["is_phishing"].astype(str).str.lower() == "true", "message_id"])
    texts = [_combine_text(msg.get("subject", ""), msg.get("body", "")) for msg in messages]
    targets = [1 if msg["message_id"] in phishing_ids else 0 for msg in messages]
    if sum(targets) < 2 or sum(1 - t for t in targets) < 2:
        raise ValueError("Training requires at least two phishing and two benign emails.")

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=2,
        max_features=8000,
        sublinear_tf=True,
        strip_accents="unicode",
    )
    matrix = vectorizer.fit_transform(texts)
    classifier = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    classifier.fit(matrix, targets)
    return TfidfLogisticClassifier(
        vectorizer=vectorizer,
        classifier=classifier,
        trained_at=datetime.now(UTC).isoformat(timespec="seconds"),
        training_samples=len(messages),
        positive_samples=sum(targets),
        training_message_ids=frozenset(msg["message_id"] for msg in messages),
    )


def load_email_labels(root: Path) -> pd.DataFrame:
    path = email_csv_path(Path(root), "email_ground_truth")
    if not path.is_file():
        raise FileNotFoundError(f"Missing evaluation labels: {path}")
    return pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8")


def save_text_classifier(model: TfidfLogisticClassifier, target: Path) -> None:
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, target)


def load_text_classifier(target: Path) -> TfidfLogisticClassifier:
    target = Path(target)
    if not target.is_file():
        raise FileNotFoundError(f"Missing phishing NLP model: {target}")
    model = joblib.load(target)
    if getattr(model, "version", None) != MODEL_VERSION:
        raise ValueError("Unsupported phishing classifier version; retrain the model.")
    return model
