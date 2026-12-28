import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import renderer
from renderer import RenderError, render

GW = "arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/gw-1"


def test_replaces_all_occurrences():
    assert render("<<a>> and <<a>> and <<b>>", {"a": "x", "b": "y"}) == "x and x and y"


def test_missing_token_fails_closed():
    with pytest.raises(RenderError, match="unresolved token <<gateway_arn>>"):
        render('resource == Gateway::"<<gateway_arn>>"', {})


def test_reports_every_missing_token():
    with pytest.raises(RenderError) as exc:
        render("<<a>> <<b>>", {})
    assert "<<a>>" in str(exc.value) and "<<b>>" in str(exc.value)


def test_preserves_iam_policy_variables():
    text = '"Resource": "arn:aws:s3:::b/${aws:PrincipalTag/team}/*", "x": "<<gateway_arn>>"'
    out = render(text, {"gateway_arn": GW})
    assert "${aws:PrincipalTag/team}" in out
    assert GW in out


def test_preserves_terraform_interpolation():
    out = render("${var.region} <<region>> ${aws:username}", {"region": "us-east-1"})
    assert out == "${var.region} us-east-1 ${aws:username}"


@pytest.mark.parametrize("bad", ["<<Foo>>", "<< a >>", "<<a-b>>", "<<1a>>", "<<>>"])
def test_malformed_tokens_fail(bad):
    with pytest.raises(RenderError, match="malformed token"):
        render(f"x {bad} y", {"a": "v"})


@pytest.mark.parametrize("value", ['a"b', "a\\b", "a b", "a\nb", "${aws:x}", "", "<<a>>"])
def test_unsafe_values_rejected(value):
    with pytest.raises(RenderError, match="unsafe or empty value"):
        render("<<a>>", {"a": value})


def test_values_are_not_rescanned():
    # A value that is itself a token name must not be expanded again.
    assert render("<<a>>", {"a": "b", "b": "x"}) == "b"


def test_no_tokens_is_identity():
    text = 'permit(principal, action, resource) when { 1 << 2 };'
    # '<< 2 }' has no closing '>>' on the same sequence, so it is not sentinel-like.
    assert render(text, {}) == text


def test_render_catalog_writes_nothing_on_failure(tmp_path):
    root = Path(__file__).resolve().parents[1]
    out = tmp_path / "out"
    with pytest.raises(RenderError):
        renderer.render_catalog(root, {"gateway_arn": GW}, out)
    assert not out.exists()


def test_render_catalog_rejects_undeclared_param(tmp_path):
    root = Path(__file__).resolve().parents[1]
    with pytest.raises(RenderError, match="not declared"):
        renderer.render_catalog(root, {"nope": "x"}, tmp_path / "o")


def test_render_catalog_full(tmp_path):
    root = Path(__file__).resolve().parents[1]
    params = {
        "gateway_arn": GW,
        "gateway_execution_role_arn": "arn:aws:iam::123456789012:role/gw-exec",
        "memory_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/mem-1",
        "approved_mcp_service_principal": "bedrock-agentcore.amazonaws.com",
        "policy_admin_principal_arn": "arn:aws:iam::123456789012:role/shield-deployer",
        "hitl_register_function_arn": "arn:aws:lambda:us-east-1:123456789012:function:hitl-register",
        "approvals_table_name": "shield-approvals",
    }
    written = renderer.render_catalog(root, params, tmp_path / "o")
    assert any(p.name == "high-value-disbursement-hitl.asl.json" for p in written)
    assert written
    for path in written:
        assert "<<" not in path.read_text(encoding="utf-8")
