"""Adversarial Learning Engine: learn behaviour classifiers from labelled sessions, and prove they are better.

Pure Python on purpose (no numpy): the models are small (a few hundred parameters) and must be inspectable.

* Model: multinomial logistic regression over standardised session features, L2-regularised, trained with
  full-batch gradient descent. Features exclude tool signatures on purpose: the behaviour model exists to catch
  agents that signatures miss.
* Evaluation: deterministic split by session key, so the same session is always on the same side. A candidate is
  compared with the heuristic classifier on the same holdout; abstaining ("inconclusive") counts as a miss for both.
* Promotion: recommended only when macro-F1 beats the heuristic by a margin on real (analyst-labelled) holdout
  data, or on synthetic data when no real holdout exists, and every class has enough examples.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

FEATURES = (
    "rate_per_min", "median_gap_s", "gap_cv", "think_time_ratio", "subsecond_gap_ratio", "unique_path_ratio",
    "max_depth", "post_ratio", "browser_header_ratio", "tool_ua_ratio", "user_agent_changes", "followed_link_count",
    "maze_pages", "canary_reuse", "requests", "duration_s",
)
LOG_FEATURES = {"rate_per_min", "median_gap_s", "requests", "duration_s", "followed_link_count", "maze_pages", "max_depth"}
CLASSES = ("llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely")
MIN_PER_CLASS = 5
ABSTAIN_BELOW = 0.5
PROMOTE_MARGIN = 0.02


def vector(features: dict[str, Any]) -> list[float]:
    out = []
    for f in FEATURES:
        v = float(features.get(f) or 0.0)
        out.append(math.log1p(max(0.0, v)) if f in LOG_FEATURES else v)
    return out


def split(rows: list[dict[str, Any]], holdout: float = 0.25) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    train, test = [], []
    for r in rows:
        h = int(hashlib.sha256(r["key"].encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
        (test if h < holdout else train).append(r)
    return train, test


def _softmax(z: list[float]) -> list[float]:
    m = max(z)
    e = [math.exp(x - m) for x in z]
    s = sum(e)
    return [x / s for x in e]


def train(rows: list[dict[str, Any]], *, epochs: int = 400, lr: float = 0.5, l2: float = 1e-3) -> dict[str, Any]:
    """Fit on ``rows`` ({features, label, weight?}). Deterministic: zero init, full batch."""
    data = [(vector(r["features"]), CLASSES.index(r["label"]), float(r.get("weight", 1.0))) for r in rows if r["label"] in CLASSES]
    if not data:
        raise ValueError("No labelled sessions to train on.")
    d, k = len(FEATURES), len(CLASSES)
    mean = [sum(x[i] for x, _, _ in data) / len(data) for i in range(d)]
    std = [math.sqrt(sum((x[i] - mean[i]) ** 2 for x, _, _ in data) / len(data)) or 1.0 for i in range(d)]
    xs = [([(x[i] - mean[i]) / std[i] for i in range(d)], y, w) for x, y, w in data]
    # Balance classes so a common class does not drown a rare one.
    counts = [sum(1 for _, y, _ in xs if y == c) for c in range(k)]
    cw = [len(xs) / (k * c) if c else 0.0 for c in counts]
    W = [[0.0] * d for _ in range(k)]
    b = [0.0] * k
    total_w = sum(w * cw[y] for _, y, w in xs)
    for _ in range(epochs):
        gW = [[0.0] * d for _ in range(k)]
        gb = [0.0] * k
        for x, y, w in xs:
            p = _softmax([sum(W[c][i] * x[i] for i in range(d)) + b[c] for c in range(k)])
            s = w * cw[y]
            for c in range(k):
                err = (p[c] - (1.0 if c == y else 0.0)) * s
                gb[c] += err
                row = gW[c]
                for i in range(d):
                    row[i] += err * x[i]
        for c in range(k):
            b[c] -= lr * gb[c] / total_w
            for i in range(d):
                W[c][i] -= lr * (gW[c][i] / total_w + l2 * W[c][i])
    return {"type": "multinomial_logistic_regression", "classes": list(CLASSES), "features": list(FEATURES),
            "log_features": sorted(LOG_FEATURES), "mean": mean, "std": std, "weights": W, "bias": b}


def predict_proba(model: dict[str, Any], features: dict[str, Any]) -> dict[str, float]:
    x = vector(features)
    z = [(x[i] - model["mean"][i]) / model["std"][i] for i in range(len(x))]
    p = _softmax([sum(w * v for w, v in zip(model["weights"][c], z)) + model["bias"][c] for c in range(len(model["classes"]))])
    return {c: round(v, 4) for c, v in zip(model["classes"], p)}


def predict(model: dict[str, Any], features: dict[str, Any]) -> tuple[str, float, dict[str, float]]:
    proba = predict_proba(model, features)
    label, conf = max(proba.items(), key=lambda kv: kv[1])
    return (label if conf >= ABSTAIN_BELOW else "inconclusive"), conf, proba


def top_contributions(model: dict[str, Any], features: dict[str, Any], label: str, n: int = 3) -> list[tuple[str, float]]:
    """Features that pushed the score of ``label`` the most (standardised value times weight)."""
    if label not in model["classes"]:
        return []
    c = model["classes"].index(label)
    x = vector(features)
    contrib = [(f, model["weights"][c][i] * (x[i] - model["mean"][i]) / model["std"][i]) for i, f in enumerate(model["features"])]
    return sorted(contrib, key=lambda t: t[1], reverse=True)[:n]


def metrics(truth: list[str], pred: list[str]) -> dict[str, Any]:
    if not truth:
        return {"n": 0, "accuracy": None, "macro_f1": None, "abstained": 0, "per_class": {}, "confusion": {}}
    per: dict[str, Any] = {}
    f1s = []
    for c in CLASSES:
        tp = sum(1 for t, p in zip(truth, pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(truth, pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(truth, pred) if t == c and p != c)
        support = tp + fn
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / support if support else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[c] = {"support": support, "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)}
        if support:
            f1s.append(f1)
    labels = list(CLASSES) + ["inconclusive"]
    confusion = {t: {p: sum(1 for a, b in zip(truth, pred) if a == t and b == p) for p in labels} for t in CLASSES}
    return {"n": len(truth), "accuracy": round(sum(t == p for t, p in zip(truth, pred)) / len(truth), 3),
            "macro_f1": round(sum(f1s) / len(f1s), 3) if f1s else None, "abstained": sum(p == "inconclusive" for p in pred),
            "per_class": per, "confusion": confusion}


def evaluate(model: dict[str, Any], holdout: list[dict[str, Any]]) -> dict[str, Any]:
    truth = [r["label"] for r in holdout]
    return {"model": metrics(truth, [predict(model, r["features"])[0] for r in holdout]),
            "heuristic": metrics(truth, [r.get("heuristic_label") or "inconclusive" for r in holdout])}


def train_and_evaluate(real: list[dict[str, Any]], synthetic: list[dict[str, Any]], synthetic_weight: float = 0.5) -> dict[str, Any]:
    """Train on real + (down-weighted) synthetic sessions; report both holdouts and a promotion recommendation."""
    real_tr, real_te = split(real)
    syn_tr, syn_te = split(synthetic)
    rows = [dict(r, weight=1.0) for r in real_tr] + [dict(r, weight=synthetic_weight) for r in syn_tr]
    counts = {c: sum(1 for r in rows if r["label"] == c) for c in CLASSES}
    missing = [c for c, n in counts.items() if n < MIN_PER_CLASS]
    if missing:
        return {"trained": False, "reason": f"Not enough labelled sessions for: {', '.join(missing)} (need {MIN_PER_CLASS} each).",
                "train_counts": counts}
    model = train(rows)
    ev_real, ev_syn = evaluate(model, real_te), evaluate(model, syn_te)
    basis = "real" if ev_real["model"]["n"] >= 2 * len(CLASSES) else "synthetic"
    ev = ev_real if basis == "real" else ev_syn
    m, h = ev["model"]["macro_f1"] or 0.0, ev["heuristic"]["macro_f1"] or 0.0
    recommend = m >= h + PROMOTE_MARGIN
    reason = (f"Macro-F1 {m:.3f} vs heuristic {h:.3f} on the {basis} holdout ({ev['model']['n']} sessions). "
              + ("Recommended for activation." if recommend else f"Needs at least +{PROMOTE_MARGIN} to be recommended."))
    if basis == "synthetic":
        reason += " Evaluated on benchmark sessions only: confirm with analyst-labelled sessions before relying on it."
    return {"trained": True, "model": model, "train_counts": counts,
            "train_sources": {"real": len(real_tr), "synthetic": len(syn_tr)},
            "evaluation": {"real": ev_real, "synthetic": ev_syn, "basis": basis},
            "recommend": recommend, "reason": reason}
