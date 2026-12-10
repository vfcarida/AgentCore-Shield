"""CDK and Terraform must stay on the same rules (steering 10-iac-parity-cdk-tf). Offline checks of the source files."""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

def test_the_cdk_rule_id_golden_file_matches_the_terraform_formula():
    import hashlib
    import json
    import re

    rules = json.loads((REPO / "control-library" / "automated-reasoning" / "refund-compliance-rules.json").read_text(encoding="utf-8"))["rules"]
    golden = json.loads((REPO / "infra" / "cdk" / "tests" / "golden" / "ar-rule-ids.json").read_text(encoding="utf-8"))
    assert golden == {r["id"]: "R" + hashlib.sha256(r["id"].encode()).hexdigest()[:11].upper() for r in rules}
    main_tf = (REPO / "infra" / "terraform" / "modules" / "guardrails-ar" / "main.tf").read_text(encoding="utf-8")
    assert re.search(r'"R\$\{upper\(substr\(sha256\(r\.id\), 0, 11\)\)\}"', main_tf), "the Terraform formula changed; update the CDK mapping and the golden file"
    cdk = (REPO / "infra" / "cdk" / "lib" / "guardrails-ar.ts").read_text(encoding="utf-8")
    assert 'createHash("sha256")' in cdk and "slice(0, 11).toUpperCase()" in cdk
