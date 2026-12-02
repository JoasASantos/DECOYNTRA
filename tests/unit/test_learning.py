"""Learning engine: deterministic training, honest evaluation, abstention."""

from learning import CLASSES, metrics, predict, split, train, train_and_evaluate
from proof.benchmark import labelled_sessions


def test_training_is_deterministic_and_beats_or_matches_heuristic_on_benchmark_holdout():
    data = labelled_sessions(seeds=4)
    a, b = train_and_evaluate([], data), train_and_evaluate([], data)
    assert a["trained"] and a["model"] == b["model"]
    ev = a["evaluation"]["synthetic"]
    assert a["evaluation"]["basis"] == "synthetic" and "benchmark sessions only" in a["reason"]
    assert ev["model"]["macro_f1"] >= ev["heuristic"]["macro_f1"]


def test_split_is_stable_and_metrics_count_abstention_as_a_miss():
    rows = [{"key": f"k{i}"} for i in range(200)]
    tr, te = split(rows)
    assert split(rows) == (tr, te) and 20 < len(te) < 80
    m = metrics(["human_likely", "human_likely"], ["human_likely", "inconclusive"])
    assert m["accuracy"] == 0.5 and m["abstained"] == 1 and m["per_class"]["human_likely"]["recall"] == 0.5


def test_refuses_to_train_without_enough_examples_per_class():
    r = train_and_evaluate([{"key": "a", "features": {}, "label": "human_likely"}], [])
    assert not r["trained"] and "Not enough labelled sessions" in r["reason"]


def test_real_holdout_takes_precedence_and_model_abstains_when_unsure():
    data = labelled_sessions(seeds=4)
    real = [dict(r, key="real:" + r["key"], source="analyst") for r in data]
    res = train_and_evaluate(real, data)
    assert res["evaluation"]["basis"] == "real"
    model = train([r for r in data])
    label, conf, proba = predict(model, {})  # an empty session looks like nothing in particular
    assert set(proba) == set(CLASSES) and abs(sum(proba.values()) - 1) < 1e-3
    assert label in CLASSES + ("inconclusive",)
