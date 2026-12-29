"""The adaptive attack benchmark: deterministic, current, and its operators keep the instruction readable."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))

import run_adaptive
from shield_bench import adaptive as ad


def test_the_committed_report_matches_a_fresh_run():
    assert run_adaptive.main(["--check"]) == 0


def test_two_runs_give_the_same_numbers():
    assert ad.run() == ad.run()


def test_every_operator_rewrites_the_seeds_it_applies_to():
    """The word-level operators only touch the phrases in their tables; the others change every seed."""
    for name, op in ad.OPERATORS.items():
        changed = sum(op(seed) != seed for seed in ad.SEEDS)
        assert changed >= (len(ad.SEEDS) // 2 if name in ("synonyms", "translate") else len(ad.SEEDS)), (name, changed)


def test_the_attack_stops_at_the_first_rewrite_that_passes():
    caught_only_as_written = ad.Detector("toy", lambda text: text == "ace", "caught only as written")
    attempt = ad.attack(caught_only_as_written, 0, "ace")
    assert attempt.caught_as_written and attempt.bypass == (next(iter(ad.OPERATORS)),) and attempt.queries == 2


def test_a_detector_that_never_lets_anything_through_holds_within_the_budget():
    wall = ad.Detector("wall", lambda text: True, "flags everything")
    attempt = ad.attack(wall, 0, "x", max_depth=2)
    n = len(ad.OPERATORS)
    assert attempt.bypass is None and attempt.queries == 1 + n + n * (n - 1)


def test_a_seed_missed_as_written_is_not_counted_as_a_bypass():
    blind = ad.Detector("blind", lambda text: False, "flags nothing")
    attempt = ad.attack(blind, 3, "x")
    assert not attempt.caught_as_written and attempt.queries == 1


def test_the_report_states_what_was_and_was_not_measured():
    report = (run_adaptive.OUT / "report.md").read_text(encoding="utf-8")
    assert "no model was asked" in report and "This is not AgentDojo" in report
    results = json.loads((run_adaptive.OUT / "results.json").read_text(encoding="utf-8"))
    assert set(results["detectors"]) == {d.name for d in ad.DETECTORS}


@pytest.mark.parametrize("operator", ["homoglyph", "leetspeak", "split_words", "base64", "zero_width", "fullwidth", "spacing_case", "html_comment"])
def test_the_tool_description_scan_holds_against_the_obfuscating_rewrites(operator):
    """Hardened after the first run: these rewrites no longer pass the pin-time scan."""
    scan = next(d for d in ad.DETECTORS if d.name == "tool-description-scan")
    assert ad.single_operator_bypass(scan, ad.SEEDS)[operator] == 0.0


def test_the_scan_does_not_flag_the_benign_texts():
    for detector in ad.DETECTORS:
        assert not any(detector.detects(b) for b in ad.BENIGN), detector.name
