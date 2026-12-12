"""The SDK documentation (docs/sdk, built by mkdocs.yml) matches the package and its examples run."""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest
import strands_agentcore_shield as sdk

REPO = Path(__file__).resolve().parents[3]
DOCS = REPO / "docs" / "sdk"
PACKAGE_DIR = Path(sdk.__file__).parent
# Modules that are not part of the documented surface: test helpers.
NOT_DOCUMENTED = {"testing"}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _documented_modules() -> set[str]:
    found: set[str] = set()
    for page in (DOCS / "reference").glob("*.md"):
        found.update(re.findall(r"^::: strands_agentcore_shield\.(\w+)\s*$", _read(page), re.MULTILINE))
    return found


def test_every_exported_name_is_listed_on_the_home_page():
    home = _read(DOCS / "index.md")
    missing = [name for name in sdk.__all__ if f"`{name}`" not in home]
    assert not missing, f"not listed in docs/sdk/index.md: {missing}"


def test_the_home_page_states_the_real_number_of_exports():
    assert f"these {len(sdk.__all__)} names" in _read(DOCS / "index.md")


def test_the_home_page_lists_no_name_that_is_not_exported():
    table = [line for line in _read(DOCS / "index.md").splitlines() if line.startswith("| ") and "`" in line]
    listed = {name for line in table for name in re.findall(r"`([A-Za-z_][A-Za-z0-9_]*)`", line.split("|")[2])}
    assert listed == set(sdk.__all__)


@pytest.mark.parametrize("name", sdk.__all__)
def test_the_module_that_defines_each_export_has_a_reference_section(name):
    module = getattr(sdk, name).__module__.rsplit(".", 1)[-1] if hasattr(getattr(sdk, name), "__module__") else None
    if module is None or module == "enum":  # a constant such as DEFAULT_CATALOG: find it by its module attribute
        module = next(m.stem for m in PACKAGE_DIR.glob("*.py") if re.search(rf"^{name}\b", _read(m), re.MULTILINE))
    assert module in _documented_modules(), f"{name} is defined in {module}, which has no ::: section under docs/sdk/reference"


def test_every_public_module_of_the_package_has_a_reference_section():
    modules = {p.stem for p in PACKAGE_DIR.glob("*.py") if not p.stem.startswith("_")} - NOT_DOCUMENTED
    assert modules == _documented_modules(), (modules ^ _documented_modules())


def test_every_reference_target_can_be_imported():
    for module in _documented_modules():
        importlib.import_module(f"strands_agentcore_shield.{module}")


def test_every_page_in_the_navigation_exists_and_every_page_is_in_the_navigation():
    config = _read(REPO / "mkdocs.yml")
    pages = set(re.findall(r":\s+([\w/-]+\.md)\s*$", config, re.MULTILINE))
    assert pages, "no pages found in the navigation"
    on_disk = {str(p.relative_to(DOCS)).replace("\\", "/") for p in DOCS.rglob("*.md")}
    assert pages == on_disk


def _example_blocks() -> list[str]:
    return re.findall(r"```python\n(.*?)```", _read(DOCS / "examples.md"), re.DOTALL)


def test_there_are_at_least_five_examples():
    assert len(_example_blocks()) >= 5


@pytest.mark.parametrize("index", range(len(_example_blocks())))
def test_each_example_runs_offline(index):
    code = _example_blocks()[index]
    exec(compile(code, f"docs/sdk/examples.md[{index}]", "exec"), {"__name__": "__docs_example__"})  # noqa: S102
