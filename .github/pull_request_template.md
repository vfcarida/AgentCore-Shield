## What and why

<!-- One or two sentences: the problem, and what this change does about it. Link the issue or ADR. -->

## How it was verified

<!-- The commands you ran and their result, for example `uv run pytest -q packages`. Say what you could not check
(for example: "not run against AWS"). -->

## Checklist

- [ ] One logical change, with Conventional Commit messages
- [ ] A test that failed before the change and passes after it (or: why there is none)
- [ ] Terraform and CDK changed together, or neither (`infra/terraform/verify_parity.py` passes)
- [ ] Controls only in `control-library/`, and every `<<param>>` is declared in `catalog.yaml`
- [ ] Fails closed: an error in a check denies the request
- [ ] No secret, token, personal data or raw prompt in code, fixtures, cassettes or logs; no `.env` file
- [ ] New `*` in IAM? Then a row in `docs/adr/0001-wildcard-resources.md`
- [ ] Actions pinned by commit SHA, images by digest, tools by version
- [ ] Docs updated, and they claim only what was verified
