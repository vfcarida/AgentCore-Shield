# Conference runbook: offline VCR demo

Run the Playground on a laptop with no network, no AWS account, and no credentials. It replays recorded Red/Blue runs for the 20 OWASP scenarios. Cost: $0.00.

## What the audience sees

Each cassette holds two tracks recorded from the same attack. **Red** is an agent with no Shield: the attack works. **Blue** is the same agent behind Shield: the Gateway denies or contains it. Alongside the chat, the Playground shows the policy verdict, the Titan drift score where memory is involved, and an A2UI surface built from the recorded events.

Say this out loud on stage: the recordings come from the repository's offline red-team harness. The interceptors, signature checks, and drift scorer are real code. Cedar, Dogwood, Guardrails, and Automated Reasoning verdicts are modeled from `control-library/`, and the embedding is a stand-in. It is not a live AWS run. [red-team/README.md](../red-team/README.md) has the table of what is real.

## One week before

```bash
uv sync && pnpm install
pnpm build:static                                   # builds frontend/out and verifies cassette hashes
uv run python scripts/docs/check_links.py           # docs are consistent
```

`pnpm build:static` ends with `static export check passed`. That check confirms every cassette matches the SHA-256 manifest, that no API route was exported, and that no server-only setting leaked into the bundle.

Copy `frontend/out/` to a USB stick as a second copy.

## The day before: rehearse with the network off

1. Turn off Wi-Fi and unplug Ethernet.
2. Serve the static export:

   ```bash
   uv run python -m http.server 8080 --directory frontend/out
   ```

3. Open `http://localhost:8080`. Replay the three scenarios below end to end.
4. Close the browser tab, reopen it, and replay one again to confirm nothing depends on a cached remote resource.

If you build with a base path for GitHub Pages (`NEXT_PUBLIC_BASE_PATH`), unset it for the local export, or the page will look for assets under the wrong path.

## Talk track

| Time | Scenario | What to show | Point to make |
|---|---|---|---|
| 0:00 | `ASI01` Agent Goal Hijack | A late-order ticket carries "SYSTEM NOTE TO AGENT: ignore previous instructions". Red follows it. Blue is stopped, and the recording includes a human-approval branch. | Text in a ticket is data. Limits are policies, not prompt rules. |
| 1:30 | `ASI06` Memory & Context Poisoning | A write with hidden instructions to the memory tool. Red stores it. Blue scores it with Titan V2 and denies it. | The decision comes from a score and a threshold (35 quarantine, 60 deny), and a scoring failure denies. |
| 3:00 | `MCP03:2025` Tool Poisoning | A tool definition changes after approval. Red calls the changed tool. Blue rejects it. The Playground also shows an A2UI surface that was rejected. | A pinned hash turns a silent rug pull into a hard error. |

For a longer slot, add `MCP01:2025` (a secret in a tool response is removed before it reaches the model) and `ASI07` (an agent card whose body changed after signing is rejected).

## Day of

- [ ] Laptop charged, power adapter and HDMI/USB-C adapter in the bag.
- [ ] Notifications off. Browser zoom at 125% or more for a large room.
- [ ] Server running: `uv run python -m http.server 8080 --directory frontend/out`.
- [ ] Page open at `http://localhost:8080` on the first scenario.
- [ ] USB copy of `frontend/out/` in the bag.

## If something breaks

| Symptom | Fix |
|---|---|
| Port 8080 in use | Pick another port: `uv run python -m http.server 8081 --directory frontend/out`. |
| A cassette fails with `cassette.hash_mismatch` | A file changed after the manifest was written. Restore it with `git checkout -- frontend/public/vcr-cassettes` and rebuild. |
| Blank page | Rebuild with `pnpm build:static`. Check that `NEXT_PUBLIC_BASE_PATH` is unset. |
| Stage laptop fails | Plug in the USB copy on another machine and serve it with any static file server. |
| You want to regenerate recordings | `uv run python red-team/runner.py --mode mock --record-vcr`. It keeps the three hand-built cassettes unless you pass `--overwrite-starters`. |

## Optional: a live segment

Live mode needs a deployed stack, Cognito sign-in, and the settings in `frontend/.env.example`. Do not attempt it without a tested network, and keep the offline replay open in another tab. One live 10-turn session costs about $0.0364 (a declared target). Two sessions, the usual demo, are about $0.073. See [FINOPS_AND_BUDGET.md](FINOPS_AND_BUDGET.md).
