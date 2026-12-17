from collections import Counter
from dataclasses import dataclass
import json
from math import exp, log, sqrt
import re

import numpy as np

from .corpus import model_text


def terms(text):
    words = re.findall(r"(?u)\b\w{2,}\b", text)
    yield from ("w:" + word for word in words)
    yield from ("w:" + left + " " + right for left, right in zip(words, words[1:]))
    for length in (3, 4, 5):
        yield from ("c:" + text[index:index + length] for index in range(len(text) - length + 1))


@dataclass
class Classifier:
    backend: str
    vocabulary: dict
    idf: list
    weights: list
    intercept: float

    def score(self, subject, body):
        text = model_text(subject or "", body or "")
        if not text:
            return None
        counts = Counter(self.vocabulary[token] for token in terms(text) if token in self.vocabulary)
        if not counts:
            return None
        vector = [(index, (1 + log(count)) * self.idf[index]) for index, count in counts.items()]
        norm = sqrt(sum(value * value for _, value in vector))
        linear = self.intercept + sum(self.weights[index] * value / norm for index, value in vector)
        return 1 / (1 + exp(-max(-50, min(50, linear))))

    def save(self, path):
        staged = path.with_suffix(".tmp")
        staged.write_text(json.dumps({"version": 1, **vars(self)}, allow_nan=False), encoding="utf-8")
        staged.replace(path)

    @classmethod
    def load(cls, path):
        values = json.loads(path.read_text(encoding="utf-8"))
        if values.pop("version") != 1:
            raise ValueError("Unsupported email model version.")
        return cls(**values)


def train(records, backend="sklearn"):
    texts = [model_text(item["subject"], item["body"]) for item in records]
    target = np.asarray([item["label"] for item in records], dtype=float)
    if set(target) != {0, 1}:
        raise ValueError("Training requires independently labeled legitimate and phishing messages.")
    if backend == "sklearn":
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression

        vectorizer = TfidfVectorizer(analyzer=terms, sublinear_tf=True, min_df=2, max_features=14_000)
        matrix = vectorizer.fit_transform(texts)
        model = LogisticRegression(class_weight="balanced", C=4, max_iter=400, random_state=42).fit(matrix, target)
        return Classifier("scikit-learn", vectorizer.vocabulary_, vectorizer.idf_.tolist(),
                          model.coef_[0].tolist(), float(model.intercept_[0]))
    if backend != "scipy":
        raise ValueError("Unknown email training backend.")
    return train_scipy(texts, target)


def train_scipy(texts, target):
    from scipy.optimize import minimize
    from scipy.sparse import csr_matrix
    from scipy.special import expit

    documents = [Counter(terms(text)) for text in texts]
    frequencies = Counter(token for document in documents for token in document)
    totals = Counter()
    for document in documents:
        totals.update(document)
    selected = sorted((token for token, count in frequencies.items() if count >= 2),
                      key=lambda token: (-totals[token], token))[:14_000]
    vocabulary = {token: index for index, token in enumerate(selected)}
    if not vocabulary:
        raise ValueError("Training messages have insufficient shared vocabulary.")
    idf = [log((1 + len(documents)) / (1 + frequencies[token])) + 1 for token in selected]
    values, indices, offsets = [], [], [0]
    for document in documents:
        row = [(vocabulary[token], (1 + log(count)) * idf[vocabulary[token]])
               for token, count in document.items() if token in vocabulary]
        norm = sqrt(sum(value * value for _, value in row)) or 1
        indices.extend(index for index, _ in row)
        values.extend(value / norm for _, value in row)
        offsets.append(len(values))
    matrix = csr_matrix((values, indices, offsets), shape=(len(documents), len(selected)))
    weights = np.where(target == 1, len(target) / (2 * target.sum()), len(target) / (2 * (1 - target).sum()))

    def objective(params):
        vector, bias = params[:-1], params[-1]
        logits = matrix @ vector + bias
        loss = np.dot(weights, np.logaddexp(0, logits) - target * logits) + .125 * np.dot(vector, vector)
        error = weights * (expit(logits) - target)
        gradient = np.r_[matrix.T @ error + .25 * vector, error.sum()]
        return loss, gradient

    fit = minimize(objective, np.zeros(len(selected) + 1), jac=True, method="L-BFGS-B", options={"maxiter": 400})
    if not fit.success:
        raise ValueError("Logistic regression did not converge: " + str(fit.message))
    return Classifier("SciPy TF-IDF + logistic regression", vocabulary, idf, fit.x[:-1].tolist(), float(fit.x[-1]))
