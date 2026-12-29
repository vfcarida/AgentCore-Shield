"""scripts/terraform_test.py: the steps CI runs, one shared plugin cache, cleanup after each module, a disk floor."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("terraform_test", REPO / "scripts" / "terraform_test.py")
assert _spec and _spec.loader
tt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tt)


class Recorder:
    def __init__(self, fail: set[tuple[str, str]] | None = None) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.fail = fail or set()

    def __call__(self, argv, cwd, env):
        where = "(root)" if cwd == tt.ROOT else cwd.name
        self.calls.append((where, argv[1], env["TF_PLUGIN_CACHE_DIR"]))
        (cwd / ".terraform").mkdir(exist_ok=True) if argv[1] == "init" and cwd != tt.ROOT else None
        return 1 if (where, argv[1]) in self.fail else 0


@pytest.fixture
def fake_modules(tmp_path, monkeypatch):
    root = tmp_path / "infra" / "terraform"
    for name in ("alpha", "beta", "gamma"):
        (root / "modules" / name / "tests").mkdir(parents=True)
    (root / "modules" / "no-tests").mkdir()
    monkeypatch.setattr(tt, "REPO", tmp_path)
    monkeypatch.setattr(tt, "ROOT", root)
    monkeypatch.setattr(tt, "MODULES", root / "modules")
    monkeypatch.setenv("TERRAFORM", "terraform-bin")
    return root


def test_it_runs_the_ci_steps_with_one_plugin_cache_and_cleans_each_module(fake_modules, tmp_path):
    rec = Recorder()
    cache = tmp_path / "cache"
    assert tt.main(["--plugin-cache", str(cache)], runner=rec, disk=lambda _: 50.0) == 0
    assert [c[:2] for c in rec.calls[:4]] == [("(root)", "fmt"), ("(root)", "init"), ("(root)", "validate"), ("(root)", "test")]
    assert [c[:2] for c in rec.calls[4:]] == [(m, s) for m in ("alpha", "beta", "gamma") for s in ("init", "test")]
    assert {c[2] for c in rec.calls} == {str(cache)} and cache.is_dir()
    assert not any((fake_modules / "modules" / m / ".terraform").exists() for m in ("alpha", "beta", "gamma"))


def test_a_failing_module_is_still_cleaned_and_fails_the_run(fake_modules, capsys):
    rec = Recorder(fail={("beta", "test")})
    assert tt.main(["alpha", "beta"], runner=rec, disk=lambda _: 50.0) == 1
    assert not (fake_modules / "modules" / "beta" / ".terraform").exists()
    out = capsys.readouterr().out
    assert "beta" in out and "FAIL" in out and "(root)" not in out


def test_a_failed_init_skips_that_module_test(fake_modules):
    rec = Recorder(fail={("alpha", "init")})
    assert tt.main(["alpha"], runner=rec, disk=lambda _: 50.0) == 1
    assert [c[:2] for c in rec.calls] == [("alpha", "init")]


def test_it_stops_before_a_module_when_the_disk_is_low(fake_modules, capsys):
    rec = Recorder()
    free = iter([50.0, 1.0])
    assert tt.main(["alpha", "beta", "gamma"], runner=rec, disk=lambda _: next(free)) == 1
    assert [c[0] for c in rec.calls] == ["alpha", "alpha"]
    assert "skipped: less than 2 GB free" in capsys.readouterr().out


def test_root_only_and_unknown_modules(fake_modules):
    rec = Recorder()
    assert tt.main(["--root-only"], runner=rec, disk=lambda _: 50.0) == 0
    assert {c[0] for c in rec.calls} == {"(root)"}
    with pytest.raises(SystemExit):
        tt.main(["no-tests"], runner=rec)


def test_it_refuses_to_run_without_terraform(fake_modules, monkeypatch):
    monkeypatch.delenv("TERRAFORM")
    monkeypatch.setattr(tt.shutil, "which", lambda _: None)
    assert tt.main([], runner=Recorder()) == 1


def test_the_real_module_list_matches_the_repository():
    names = tt.modules_with_tests()
    assert len(names) == 18 and "lambdas" in names


def test_a_locked_terraform_directory_is_retried_then_reported(fake_modules, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(tt, "clean", lambda module_dir: calls.append(module_dir.name) or False)
    assert tt.main(["alpha"], runner=Recorder(), disk=lambda _: 50.0) == 0
    assert calls == ["alpha"]
    assert "could not delete .terraform" in capsys.readouterr().out


def test_clean_retries_until_the_directory_is_gone(tmp_path, monkeypatch):
    (tmp_path / ".terraform").mkdir()
    tries = []

    def flaky_rmtree(path, ignore_errors):
        tries.append(1)
        if len(tries) == 3:
            path.rmdir()

    monkeypatch.setattr(tt.shutil, "rmtree", flaky_rmtree)
    assert tt.clean(tmp_path, attempts=5, wait=0) is True and len(tries) == 3
    (tmp_path / ".terraform").mkdir()
    tries.clear()
    monkeypatch.setattr(tt.shutil, "rmtree", lambda path, ignore_errors: tries.append(1))
    assert tt.clean(tmp_path, attempts=2, wait=0) is False and len(tries) == 2
