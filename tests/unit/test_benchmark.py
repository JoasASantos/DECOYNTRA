"""Autonomous Adversary Benchmark: reproducible, isolated, and it shows what each configuration buys."""

from proof.benchmark import run_benchmark


def test_benchmark_is_reproducible_from_seeds():
    a, b = run_benchmark(2), run_benchmark(2)
    assert a["overall"] == b["overall"] and a["behavior_confusion"] == b["behavior_confusion"]


def test_adaptive_configurations_impose_cost_without_false_positives():
    r = run_benchmark(3)
    o = r["overall"]
    assert o["static"]["mean_agent_time_burned_s"] == 0 and o["static"]["mean_fiction_ratio"] == 0
    assert o["adaptive"]["mean_agent_time_burned_s"] > 0
    assert o["adaptive_behavior"]["mean_agent_time_burned_s"] > o["adaptive"]["mean_agent_time_burned_s"]
    for cfg in o.values():
        assert cfg["false_positive_rate"] == 0.0


def test_known_agent_is_attributed_trapped_and_linked_when_adaptive():
    p = run_benchmark(3)["by_profile"]["known_agent"]
    assert p["static"]["attribution_accuracy"] == 1.0 and p["static"]["bait_taken_rate"] == 0
    assert p["adaptive"]["critical_rate"] == 1.0
    assert p["adaptive"]["bait_taken_rate"] == 1.0 and p["adaptive"]["sessions_linked_rate"] == 1.0


def test_behaviour_trigger_closes_the_unknown_agent_gap():
    p = run_benchmark(3)["by_profile"]["unknown_agent"]
    assert p["adaptive"]["identification_rate"] == 0.0  # no fingerprint, never engaged, stays inconclusive
    assert p["adaptive_behavior"]["identification_rate"] == 1.0
    assert p["adaptive_behavior"]["mean_agent_time_burned_s"] > 0


def test_results_state_their_limitations():
    r = run_benchmark(1)
    assert r["limitations"] and r["benchmark_version"].startswith("aab-")
