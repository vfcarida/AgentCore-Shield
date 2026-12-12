"""Docs tooling: the visuals generator, the link checker, CI, and the maintenance-bot spec."""
from __future__ import annotations

import copy
import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
DOCS_SCRIPTS = REPO / "scripts" / "docs"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, DOCS_SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gv = load("generate_visuals")
cl = load("check_links")

ASSET_NAMES = [name for name, _ in gv.FIGURES.values()]


# ---- assets --------------------------------------------------------------------------------------

def test_all_ten_assets_exist_and_are_not_empty():
    for name in ASSET_NAMES:
        for ext in ("svg", "png"):
            path = REPO / "docs" / "assets" / f"{name}.{ext}"
            assert path.is_file() and path.stat().st_size > 10_000, path


def test_png_is_300_dpi_sized():
    import struct

    for name in ASSET_NAMES:
        data = (REPO / "docs" / "assets" / f"{name}.png").read_bytes()
        width, height = struct.unpack(">II", data[16:24])
        assert width >= 4800 and height >= 2800, (name, width, height)  # 16 in at 300 dpi


def test_svgs_have_no_generator_credit_or_timestamp():
    for name in ASSET_NAMES:
        text = (REPO / "docs" / "assets" / f"{name}.svg").read_text(encoding="utf-8")
        assert "matplotlib.org" not in text.lower() and "<dc:date>" not in text, name
        assert "<text" not in text, f"{name} keeps live text; fonts would differ between viewers"


def test_generation_is_deterministic(tmp_path: Path):
    one, two = tmp_path / "a", tmp_path / "b"
    gv.generate(one, [3], png=False)
    gv.generate(two, [3], png=False)
    assert (one / "03-kiro-credit-arbitrage.svg").read_bytes() == (two / "03-kiro-credit-arbitrage.svg").read_bytes()


def test_committed_svgs_match_a_fresh_render():
    assert gv.check(None) == 0


# ---- the numbers behind the charts ---------------------------------------------------------------

def test_credit_model_reproduces_the_stated_figures():
    m = gv.credit_model(gv.load_inputs())
    assert round(m["effective"], 2) == 1.16
    assert round(m["buffer_pct"], 1) == 17.1
    assert round(m["planned"]) == 6632
    assert m["sol"]["multiplier"] == 4.4 and m["sol"]["long_context_multiplier"] == 8.8 and m["threshold"] == 272000
    assert m["exhaust_cliff"] < m["exhaust_short"] < m["days"]


def test_credit_model_refuses_inputs_that_break_a_stated_claim():
    inputs = gv.load_inputs()
    bad = copy.deepcopy(inputs)
    bad["kiro_credits"]["models"][2]["share"], bad["kiro_credits"]["models"][4]["share"] = 0.40, 0.13
    with pytest.raises(SystemExit, match="effective multiplier"):
        gv.credit_model(bad)
    bad = copy.deepcopy(inputs)
    bad["kiro_credits"]["planned_work_units"]["value"] = 5000
    with pytest.raises(SystemExit, match="buffer"):
        gv.credit_model(bad)
    bad = copy.deepcopy(inputs)
    bad["kiro_credits"]["models"][0]["share"] = 0.5
    with pytest.raises(SystemExit, match="sum to 1.0"):
        gv.credit_model(bad)


def test_finops_numbers_agree_with_project_context():
    context = (REPO / "docs" / "PROJECT_CONTEXT.md").read_text(encoding="utf-8")
    inputs = gv.load_inputs()["aws_finops"]
    for key, text in (("opensearch_baseline_monthly_usd", "1,456.35"), ("scale_to_zero_monthly_usd", "2.87"), ("live_session_usd", "0.0364")):
        assert text in context, text
        assert f"{inputs[key]['value']:,}".startswith(text.split(".")[0]) or str(inputs[key]["value"]) in text.replace(",", "")
    m = gv.finops_model(gv.load_inputs())
    assert m["drop"] > 96 and round(m["demo"], 3) == 0.073 and round(m["runway"], 1) == 2.7
    assert abs(sum(a[1] for a in m["alloc"]) - m["credit"]) < 1e-6


def test_matrix_covers_all_twenty_risks_and_every_control_is_mapped():
    rows = gv.coverage_data()
    ids = [r["id"] for r in rows]
    assert ids[:10] == [f"ASI{n:02d}" for n in range(1, 11)] and ids[10:] == [f"MCP{n:02d}:2025" for n in range(1, 11)]
    assert all(max(r["shares"]) > 0 for r in rows)
    assert {r["cve"] for r in rows if r["cve"]} == {p.stem for p in (REPO / "red-team" / "scenarios" / "cve").glob("*.yaml")}
    with pytest.raises(SystemExit, match="no layer mapping"):
        gv.layer_of("a brand new control")


def test_text_that_cannot_fit_fails_loudly():
    c = gv.Canvas(4, 2)
    with pytest.raises(RuntimeError, match="does not fit"):
        c.fit(0, 0, 3, 3, "a very long sentence that cannot possibly fit in this tiny box at any size", size=14, min_size=12)


# ---- link checker --------------------------------------------------------------------------------

def test_link_checker_finds_missing_files_and_anchors(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cl, "REPO", tmp_path)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "b.md").write_text("# Real Heading\n\ntext\n", encoding="utf-8")
    (tmp_path / "a.md").write_text(
        "[ok](docs/b.md) [ok anchor](docs/b.md#real-heading) [bad file](docs/none.md) [bad anchor](docs/b.md#nope)\n"
        "![img](missing.png) [web](https://example.com/x) `[code](ignored.md)`\n```\n[fenced](ignored2.md)\n```\n"
        '<img src="docs/b.md"> <img src="gone.svg">\n',
        encoding="utf-8",
    )
    problems = cl.check_file(tmp_path / "a.md")
    joined = "\n".join(problems)
    assert len(problems) == 4, joined
    for needle in ("docs/none.md", "#nope", "missing.png", "gone.svg"):
        assert needle in joined
    assert "ignored" not in joined


def test_slug_matches_github_rules():
    assert cl.slug("2. Deploy to AWS") == "2-deploy-to-aws"
    assert cl.slug("What is `real` & what is modeled") == "what-is-real--what-is-modeled"


def test_repository_docs_have_no_broken_links():
    assert cl.main([]) == 0


# ---- README, CI, and bots ------------------------------------------------------------------------

def test_readme_embeds_the_diagrams_and_links_the_required_docs():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for needle in ("docs/assets/01-zero-trust-architecture.svg", "docs/assets/02-owasp-20-coverage-matrix.svg", "docs/assets/04-aws-finops-tco-comparison.svg",
                   "docs/ARCHITECTURE.md", "docs/FINOPS_AND_BUDGET.md", "docs/CONFERENCE_VCR_RUNBOOK.md", "workshops/WORKSHOP_GUIDE.md", "```mermaid", "<details>"):
        assert needle in readme, needle
    finops = (REPO / "docs" / "FINOPS_AND_BUDGET.md").read_text(encoding="utf-8")
    assert "assets/03-kiro-credit-arbitrage.svg" in finops and "assets/05-roadmap-60d-12m.svg" in finops


def test_readme_table_lists_every_risk_with_an_existing_test_file():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for r in gv.coverage_data():
        assert f"| {r['id']} " in readme
    for ref in re.findall(r"\]\((red-team/scenarios/[^)]+\.yaml)\)", readme):
        assert (REPO / ref).is_file(), ref


def test_ci_workflow_has_every_required_step_and_is_locked_down():
    text = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(text)
    assert ci["permissions"] == {"contents": "read"}
    assert set(ci["jobs"]) == {"python", "validate", "lambda-packages", "terraform", "cdk", "frontend"}
    for needle in ("pytest red-team/pbt", "ruff check .", "build_lambdas.py --verify", "diff -r", "validate_controls.py --all", "validate_power_schema.py", "terraform validate", "cdk synth", "pnpm build:static", "--frozen"):
        assert needle in text, needle
    uses = re.findall(r"uses:\s*(\S+)", text)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert ":latest" not in text and "pull_request_target" not in text and "secrets." not in text


def test_cdk_job_does_not_report_a_pass_when_there_is_no_cdk_app():
    steps = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]["cdk"]["steps"]
    detect = next(s for s in steps if s.get("id") == "detect")
    assert "::warning" in detect["run"] and "skipped" in detect["run"]
    gated = [s for s in steps if "Install and synthesize" in s.get("name", "")]
    assert gated and "steps.detect.outputs.present" in gated[0]["if"]


def test_maintenance_bots_run_weekly_with_heartbeat_off():
    spec = yaml.safe_load((REPO / ".kiro" / "crew" / "maintenance-bots.yaml").read_text(encoding="utf-8"))
    assert spec["defaults"]["heartbeat"] is False and spec["defaults"]["goal_check_ins"] is False
    assert len(spec["bots"]) == 2
    for bot in spec["bots"]:
        assert bot["heartbeat"] is False, bot["name"]
        assert spec["defaults"]["approval_mode"] == "reads"
        for sched in bot["schedules"]:
            minute, hour, dom, month, dow = sched["cron"].split()
            assert dom == "*" and month == "*" and dow.isdigit() and minute.isdigit() and hour.isdigit(), sched["cron"]  # once a week
    raw = (REPO / ".kiro" / "crew" / "maintenance-bots.yaml").read_text(encoding="utf-8")
    assert "heartbeat" in raw.split("version:")[0], "the credit rule must be documented in the file header"


def test_launch_playbook_uses_the_real_submit_url_and_package_name():
    text = (REPO / "docs" / "LAUNCH_PLAYBOOK.md").read_text(encoding="utf-8")
    assert "kiro.dev/registry/submit" in text and "strands-agentcore-shield" in text and "awesome-kiro" in text and "awesome-strands-agents" in text
    assert "Nothing here has been submitted yet" in text
