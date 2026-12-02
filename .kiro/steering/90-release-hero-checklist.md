---
inclusion: manual
---

# Release Checklist

Invoke manually before tagging a release.

1. Working tree is clean and `main` is up to date.
2. `docs/PROJECT_CONTEXT.md` versions and CVE list re-verified against primary sources.
3. Tests pass: `uv run pytest` and the frontend test suite.
4. VCR cassettes: all 20 OWASP scenarios replay offline, cassette hashes match the manifest, and no cassette contains secrets or PII.
5. Agent Plugins v1.0.0: `power/agentcore-shield-power/plugin.json` validates against the strict schema, with no unknown keys. `mcp.json` is stdio only. 3 skills present.
6. Both IaC stacks synthesize/plan with identical control content (`cdk synth`, `terraform plan`).
7. Tag with semantic versioning, signed: `git tag -s vX.Y.Z -m "Release vX.Y.Z"`.
8. Verify the signature: `git tag -v vX.Y.Z`. Then push the tag.
9. Publish release notes listing covered risks and CVE regression results.
