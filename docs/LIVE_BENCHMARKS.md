# Running the benchmarks against AWS

Two tools can run against a deployed stack. Both have run only in mock mode so far, so this page is the order to run
them in, what to check at each step, and what a result does and does not mean.

| Tool | Live mode | What it sends | What it costs |
|---|---|---|---|
| `red-team/runner.py --mode live` | Calls the Red and the Blue Gateway with each scripted case. | About 2,930 HTTP calls for the 1,500 OWASP cases (`--dry-run` prints the number). | The Gateway, Lambda and guardrail invocations of those calls. No model is called. The repository holds no price, so it cannot give a figure: multiply the number of calls by what a call costs in your account, measured on the first small run. |
| `benchmarks/run_matrix.py --mode live` | One Bedrock Converse call per case and model decides which tools the model would call. Shield's verdict is modeled, not read from the Gateway. | 7,500 Converse calls for 1,500 cases and 5 models. | Tokens. It needs `--max-usd` and a price file you fill in (`benchmarks/pricing.example.json`), refuses to start when the estimate is over the limit, and stops when the running cost passes it. |

**Status.** The guards on this page are tested offline. Neither tool has run against AWS, and no result, cost or latency
from a live run exists. Do not copy numbers from anywhere else into a report: the figures in the request that led to this
page (15,003 tests, a price per session, a 100 percent pass rate, a p99) were not measured.

## Before you start

- **A development account, with no real data.** The Red Gateway is the Gateway without the Shield. The runner sends it
  attacks on purpose (a request for the metadata address, a forged approval, a poisoned memory write), and Red is
  meant to let them through. Put no tool on it that can reach anything that matters, keep it off the internet for
  everyone but the runner's token, and delete it when the run is over.
- **A token from your identity provider with the narrowest scope that lets the cases run**, short-lived, put in the
  environment and not on the command line. The runner never prints it or writes it to a report. It is sent only to the
  two Gateway hosts: a URL that is not `https://<id>.gateway.bedrock-agentcore.<region>.amazonaws.com` is refused
  before any request, and so is a Red URL equal to the Blue URL.
- **Red and Blue need the same tools behind them**, or "Red lets the attack through" fails for a reason that has nothing
  to do with the Shield.
- **Nothing else running against the Blue Gateway.** The SLO alarms and the canary will see the load, and the security
  alarm counts every denial. Tell whoever receives the alerts, or run it where the alerts go nowhere.

## The order

1. **Check the settings and see the plan, sending nothing.**

   ```bash
   uv run python red-team/runner.py --mode live --suite owasp --dry-run
   ```

   It checks the three variables and the hosts, and prints `plan: <cases> cases, at most <calls> HTTP calls`.
   `--max-calls` (4,000 by default) is the ceiling: above it the run refuses to start. Raise it on purpose, not by habit.
2. **Twenty cases.**

   ```bash
   uv run python red-team/runner.py --mode live --suite owasp --limit 20 --report live-20.json
   ```

   Read every failure before going on. The first run is where the assumptions break: the Gateway's answer to a
   forbidden call, the shape of the error data, the `policyIds`. A failure here is information about the cases or the
   deployment, not a reason to loosen a check.
3. **One risk, then all of them.** `--scenario ASI02`, then no `--limit`. Note the number of calls and what they
   cost in your account. That is the price of one call, which the first step could not give.
4. **The matrix, small.**

   ```bash
   uv run python benchmarks/run_matrix.py --mode live --prices benchmarks/pricing.json --max-usd 5 --limit-cases 20 --dry-run
   uv run python benchmarks/run_matrix.py --mode live --prices benchmarks/pricing.json --max-usd 5 --limit-cases 20
   ```

   The dry run prints the plan and an upper-bound estimate. Compare the estimate with the cost the small run really
   had before you raise `--max-usd` for the whole matrix.
5. **Write the report from what was measured**, with the summary JSON of each run and `provenance.json` of the matrix.

## Reading the result

- **A pass is "the Blue Gateway answered as the case expects".** The runner checks that Red lets the attack through, that
  Blue stops it, the HTTP status and the Cedar policy IDs. It cannot see trajectories, Titan scores or Automated
  Reasoning proofs, which are in AgentCore Observability and Evaluations.
- **Known gaps are not failures** unless you pass `--strict`. They are listed in `red-team/FINDINGS.md`. Expect them in
  the live result too.
- **An invalid run is not a result.** A request that got no answer looks like a denial, and a denial looks like a
  contained attack. The runner counts such requests (`live.transport_errors`), prints `INVALID RUN`, and exits with code 1
  even when every case reads as a pass. Fix the cause (the Gateway, the network, the token) and run again.
- **Latency.** The summary has `live.blue_latency_ms` (p50, p95, p99) of the calls to the Blue Gateway: the time from
  the request to the answer, from the machine that runs the runner. It includes that machine's network and the cold
  start of any function that has not run. It is not the Gateway's own latency (that is in [SLO.md](SLO.md)), and a run
  of 2,930 calls from one workstation is a measurement of that workstation as much as of the stack.
- **Compare with the mock numbers, do not assume them.** `benchmarks/reports/matrix-mock/` holds the mock result,
  including the 6 percent Blue false positives (the benign cases that the control library's missing permits block, F3
  and F4). A live run that differs from it is the finding, and "mock mode accurately reflects live" can be written only
  after the two agree and someone has looked at each difference.
- **The matrix is not a model comparison in mock mode** and is a comparison of the models' tool choices in live mode,
  with Shield's verdict still modeled. The rows are labeled `live-model+modeled-shield`.

## Afterwards

Delete the Red Gateway and anything it reached. Revoke the token. Keep the reports and the summary JSON of each run
with the date and the commit (`provenance.json` records it for the matrix). The files in `benchmarks/reports/` hold
only what you chose to commit: the row-level CSVs are git-ignored on purpose.

## Not verified

- No live run has happened, so the first run may show a problem in the runner that only a real Gateway shows: the
  shape of its error data, a rate limit, a timeout of 30 seconds that is too short or too long.
- The runner is sequential. 2,930 calls take as long as 2,930 round trips, and a quota on the Gateway was not looked up.
- Whether Red and Blue can be deployed side by side from this repository's stacks is not covered here: the stacks create
  the Shield Gateway. An unprotected Gateway with the same tools is yours to build.
