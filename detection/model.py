from dataclasses import dataclass
from datetime import date
import json
from math import ceil, log2
from pathlib import Path
from tempfile import NamedTemporaryFile

import numpy as np

from .preprocess import Activity, features
from .rules import baselines


MODEL_VERSION = 1
TREE_COUNT = 100
SUBSAMPLE_SIZE = 256


def expected_lengths(size: int) -> np.ndarray:
    """Mean search depths for unresolved leaves of each possible size."""
    lengths = np.zeros(size + 1)
    counts = np.arange(2, size + 1)
    lengths[2:] = 2 * np.cumsum(1 / np.arange(1, size)) - 2 * (counts - 1) / counts
    return lengths


def create_tree(sample: np.ndarray, rng, depth_limit: int) -> list:
    tree = []

    def split(rows, depth):
        position = len(tree)
        tree.append([len(rows), -1, 0, -1, -1])
        if len(rows) > 1 and depth < depth_limit:
            minimum = rows.min(axis=0)
            maximum = rows.max(axis=0)
            varying = np.flatnonzero(maximum > minimum)
            if len(varying):
                feature = int(rng.choice(varying))
                cut = float(rng.uniform(minimum[feature], maximum[feature]))
                goes_left = rows[:, feature] < cut
                if goes_left.any() and not goes_left.all():
                    left = split(rows[goes_left], depth + 1)
                    right = split(rows[~goes_left], depth + 1)
                    tree[position] = [len(rows), feature, cut, left, right]
        return position

    split(sample, 0)
    return tree


def isolation_scores(trees: list, matrix: np.ndarray, sample_size: int) -> np.ndarray:
    adjustments = expected_lengths(sample_size)
    depths = np.zeros(len(matrix))
    all_rows = np.arange(len(matrix))
    for tree in trees:
        stack = [(0, all_rows, 0)]
        while stack:
            node, rows, depth = stack.pop()
            if not len(rows):
                continue
            size, feature, split, left, right = tree[node]
            if feature < 0:
                depths[rows] += depth + adjustments[size]
            else:
                goes_left = matrix[rows, feature] < split
                stack.append((left, rows[goes_left], depth + 1))
                stack.append((right, rows[~goes_left], depth + 1))
    return np.exp2(-depths / (len(trees) * adjustments[sample_size]))


@dataclass
class Model:
    trees: list
    sample_size: int
    columns: tuple[str, ...]
    baseline: dict
    training_scores: np.ndarray
    training_start: date
    training_end: date


def train(normal: Activity) -> Model:
    frame = features(normal)
    matrix = frame.to_numpy()
    if len(matrix) < 10:
        raise ValueError("Isolation Forest needs at least ten normal training sessions.")
    rng = np.random.default_rng(42)
    size = min(SUBSAMPLE_SIZE, len(matrix))
    depth = ceil(log2(size))
    trees = [create_tree(matrix[rng.choice(len(matrix), size, replace=False)], rng, depth) for _ in range(TREE_COUNT)]
    scores = np.sort(isolation_scores(trees, matrix, size))
    return Model(trees, size, tuple(frame.columns), baselines(normal), scores, normal.first_day, normal.last_day)


def anomaly_scores(model: Model, activity: Activity) -> dict[str, float]:
    if model.training_end >= activity.first_day:
        raise ValueError("Training dates must end before the analysis dataset starts. Use an earlier normal-only training run.")
    frame = features(activity)
    if model.columns != tuple(frame.columns):
        raise ValueError("The saved model uses different features. Retrain it before running detection.")
    raw = isolation_scores(model.trees, frame.to_numpy(), model.sample_size)
    percentile = np.searchsorted(model.training_scores, raw, side="left") / len(model.training_scores)
    return {session: float(score) for session, score in zip(frame.index, percentile)}


def save_model(model: Model, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": MODEL_VERSION, "trees": model.trees, "sample_size": model.sample_size, "columns": model.columns,
        "baseline": list(model.baseline.items()), "training_scores": model.training_scores.tolist(),
        "training_start": model.training_start.isoformat(), "training_end": model.training_end.isoformat(),
    }
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, suffix=".json", delete=False) as stream:
        staging = Path(stream.name)
        try:
            json.dump(payload, stream, separators=(",", ":"))
        except (ValueError, TypeError, OSError):
            stream.close()
            staging.unlink(missing_ok=True)
            raise
    try:
        staging.replace(target)
    finally:
        staging.unlink(missing_ok=True)


def load_model(target: Path) -> Model:
    payload = json.loads(target.read_text(encoding="utf-8"))
    if payload.get("version") != MODEL_VERSION:
        raise ValueError("The saved model version is unsupported. Retrain it before running detection.")
    return Model(payload["trees"], payload["sample_size"], tuple(payload["columns"]),
                 {tuple(key): tuple(value) for key, value in payload["baseline"]},
                 np.array(payload["training_scores"]), date.fromisoformat(payload["training_start"]),
                 date.fromisoformat(payload["training_end"]))
