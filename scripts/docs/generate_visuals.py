#!/usr/bin/env python3
"""Generate the five project visuals into docs/assets/ (SVG + 300 DPI PNG each).

    uv run python scripts/docs/generate_visuals.py            # write all ten files
    uv run python scripts/docs/generate_visuals.py --only 2   # one figure
    uv run python scripts/docs/generate_visuals.py --check    # fail if the committed SVGs are stale

Sources, so the pictures can be re-derived:
  * Figure 1: layer content from docs/PROJECT_CONTEXT.md (typed in below; keep in step with it).
  * Figure 2: read from red-team/scenarios/*.yaml (the `shield_controls` of every attack case)
    and control-library/catalog.yaml.
  * Figures 3 to 5: scripts/docs/visual_inputs.json. Each value is tagged declared, derived,
    or assumption, and the script refuses to draw if the inputs stop reproducing the figures
    stated in `claims`.
Output is deterministic for a given matplotlib version: fixed hash salt, no timestamps, no
generator credit. Text is converted to paths in the SVG, so it renders the same everywhere.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
import textwrap
from collections import Counter
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import yaml
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Polygon, Rectangle

REPO = Path(__file__).resolve().parents[2]
ASSETS = REPO / "docs" / "assets"
INPUTS = Path(__file__).with_name("visual_inputs.json")
SCENARIOS = REPO / "red-team" / "scenarios"
DPI = 300

# Palette: dark navy, corporate blue, orange. Text colors keep a contrast ratio above 7:1 on the panels.
NAVY_950, NAVY_900, NAVY_800, NAVY_700 = "#06142A", "#0B1F3A", "#12305A", "#1B4378"
BLUE, BLUE_LIGHT, BLUE_PALE = "#2F80ED", "#7FB2FF", "#C9DDFB"
ORANGE, ORANGE_DARK = "#FF9A1F", "#C76A00"
TEXT, MUTED, GRID = "#F4F8FF", "#A9BCD6", "#27456F"

plt.rcParams.update({
    "svg.fonttype": "path",
    "svg.hashsalt": "agentcore-shield-docs",
    "font.family": "DejaVu Sans",
    "axes.unicode_minus": False,
})
NO_META_SVG = {"Date": None, "Creator": None}
NO_META_PNG = {"Software": None}

FIGURES = {
    1: ("01-zero-trust-architecture", "AgentCore Shield: six-layer defense in depth"),
    2: ("02-owasp-20-coverage-matrix", "OWASP coverage matrix: 20 risks across 7 control layers"),
    3: ("03-kiro-credit-arbitrage", "Kiro credit plan: 8,000 credits over 60 days"),
    4: ("04-aws-finops-tco-comparison", "AWS FinOps: $4,000 credit runway and post-credit TCO"),
    5: ("05-roadmap-60d-12m", "Roadmap: 9-week build sprint and 12-month launch"),
}


# ---------------------------------------------------------------------------------------------
# drawing helpers
# ---------------------------------------------------------------------------------------------

class Canvas:
    """A full-figure axes in units of 0.1 inch, with y pointing down, and text that fits its box."""

    def __init__(self, width_in: float, height_in: float) -> None:
        self.w, self.h = width_in * 10, height_in * 10
        self.fig = plt.figure(figsize=(width_in, height_in), dpi=100, facecolor=NAVY_950)
        self.ax = self.fig.add_axes([0, 0, 1, 1])
        self.ax.set_xlim(0, self.w)
        self.ax.set_ylim(self.h, 0)
        self.ax.axis("off")
        self._renderer = self.fig.canvas.get_renderer()

    def units(self, px: float) -> float:
        return px / self.fig.dpi * 10

    def rect(self, x, y, w, h, fc=NAVY_800, ec=None, lw=1.0, r=0.0, z=1, alpha=1.0, ls="-", hatch=None):
        if r:
            p = FancyBboxPatch((x + r, y + r), w - 2 * r, h - 2 * r, boxstyle=f"round,pad={r},rounding_size={r}", fc=fc, ec=ec or "none", lw=lw, zorder=z, alpha=alpha, ls=ls, hatch=hatch)
        else:
            p = Rectangle((x, y), w, h, fc=fc, ec=ec or "none", lw=lw, zorder=z, alpha=alpha, ls=ls, hatch=hatch)
        self.ax.add_patch(p)
        return p

    def arrow(self, x0, y0, x1, y1, color=BLUE_LIGHT, lw=2.0, z=3, style="-|>", ms=14):
        self.ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle=style, mutation_scale=ms, color=color, lw=lw, zorder=z, shrinkA=0, shrinkB=0))

    def _measure(self, s: str, size: float, weight: str, spacing: float) -> tuple[float, float]:
        t = self.ax.text(0, 0, s.replace("$", r"\$"), fontsize=size, fontweight=weight, linespacing=spacing)
        bb = t.get_window_extent(self._renderer)
        t.remove()
        return self.units(bb.width), self.units(bb.height)

    def text(self, x, y, s, size=12, color=TEXT, weight="normal", ha="left", va="center", rotation=0, z=5, style="normal", spacing=1.25):
        return self.ax.text(x, y, s.replace("$", r"\$"), fontsize=size, color=color, fontweight=weight, ha=ha, va=va, rotation=rotation, zorder=z, fontstyle=style, linespacing=spacing)

    def fit(self, x, y, w, h, s, size=12, min_size=7.5, color=TEXT, weight="normal", align="center", valign="center", pad=0.9, spacing=1.2, z=5, style="normal"):
        """Draw ``s`` inside the box (x, y, w, h), wrapping and shrinking until it fits. Fails loudly if it cannot."""
        aw, ah = w - 2 * pad, h - 2 * pad
        paragraphs = s.split("\n")
        cur = size
        while cur >= min_size - 1e-9:
            longest = max(len(p) for p in paragraphs)
            for width in range(longest, 3, -1):
                wrapped = "\n".join("\n".join(textwrap.wrap(p, width=width, break_long_words=False, break_on_hyphens=False)) or "" for p in paragraphs)
                tw, th = self._measure(wrapped, cur, weight, spacing)
                if tw <= aw and th <= ah:
                    ha = {"center": "center", "left": "left", "right": "right"}[align]
                    tx = {"center": x + w / 2, "left": x + pad, "right": x + w - pad}[align]
                    ty = {"center": y + h / 2, "top": y + pad + th / 2, "bottom": y + h - pad - th / 2}[valign]
                    return self.text(tx, ty, wrapped, size=cur, color=color, weight=weight, ha=ha, va="center", z=z, style=style, spacing=spacing)
                if tw <= aw and th > ah:
                    continue  # fewer characters per line gives more lines; keep trying only if width fails
            cur -= 0.25
        raise RuntimeError(f"text does not fit its box ({w:.1f} x {h:.1f} units, min size {min_size}): {s!r}")

    def save(self, name: str, title: str, out: Path, png: bool = True) -> list[Path]:
        written = []
        svg = out / f"{name}.svg"
        self.fig.savefig(svg, format="svg", facecolor=NAVY_950, metadata={**NO_META_SVG, "Title": title})
        # matplotlib writes the SVG as text, so Windows gives CRLF and Linux gives LF. The files are compared byte for
        # byte (--check, and `-text` in .gitattributes), so they are always written with LF.
        svg.write_bytes(svg.read_bytes().replace(b"\r\n", b"\n"))
        written.append(svg)
        if png:
            path = out / f"{name}.png"
            self.fig.savefig(path, format="png", dpi=DPI, facecolor=NAVY_950, metadata=NO_META_PNG)
            written.append(path)
        plt.close(self.fig)
        return written


def title_block(c: Canvas, title: str, subtitle: str) -> None:
    c.text(5, 6.5, title, size=24, weight="bold")
    c.text(5, 11.5, subtitle, size=12.5, color=MUTED)
    c.ax.plot([5, c.w - 5], [14.5, 14.5], color=ORANGE, lw=2.0, zorder=2, solid_capstyle="butt")


def footer(c: Canvas, text: str) -> None:
    c.text(5, c.h - 3.2, text, size=9.5, color=MUTED)


def style_axes(ax, grid_axis="y") -> None:
    ax.set_facecolor(NAVY_900)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(MUTED)
    ax.tick_params(colors=TEXT, labelsize=11)
    if grid_axis:
        ax.grid(axis=grid_axis, color=GRID, lw=0.8)
        ax.set_axisbelow(True)


def load_inputs() -> dict[str, Any]:
    return json.loads(INPUTS.read_text(encoding="utf-8"))


def fmt_usd(v: float) -> str:
    if v >= 100:
        return f"${v:,.0f}" if float(v).is_integer() else f"${v:,.2f}"
    return f"${v:,.2f}" if v >= 1 else f"${v:.4g}" if v else "$0.00"


# ---------------------------------------------------------------------------------------------
# figure 1: architecture
# ---------------------------------------------------------------------------------------------

ARCH_LAYERS = [
    ("1", "Edge", "AG-UI 1.0 and A2UI 1.0", [
        ("Next.js Playground\nCopilotKit v2", 1.0),
        ("AG-UI 1.0 events\nA2UI 1.0 surfaces, server-side data binding", 1.5),
        ("Offline VCR engine\n20 cassettes, SHA-256 manifest", 1.3),
    ]),
    ("2", "Runtime", "AgentCore Runtime v2", [
        ("Runtime v2, platformVersion V2\nmicroVM (Firecracker), linux/arm64", 1.5),
        ("Strands agents: supervisor, triage, policy-auditor, memory-forensics, action-executor", 1.8),
        ("A2A calls\nES256 JWS agent cards, SigV4", 1.2),
    ]),
    ("3", "Identity", "On-behalf-of delegation", [
        ("Cognito / IdP JWT\nmissing config = deny", 1.2),
        ("OBO token exchange\nRFC 8693", 1.2),
        ("JWT bearer assertion\nRFC 7523", 1.1),
    ]),
    ("4", "Gateway", "The only path to tools", [
        ("REQUEST and RESPONSE interceptors v1.0", 1.3),
        ("Cedar\ndefinition.cedar", 0.9),
        ("Guardrails suppressOutput\nDogwood Temporal\ndefinition.policy", 1.3),
        ("Automated Reasoning", 1.0),
        ("Step Functions HITL\npinned state machine", 1.2),
    ]),
    ("5", "Memory", "Episodic memory, one namespace per actor", [
        ("Resource policy\naws:SourceArn = Gateway", 1.2),
        ("Titan Text Embeddings V2 interceptor\nallow < 35, quarantine < 60, deny >= 60", 1.8),
        ("S3 Vectors ENHANCED\n1024-d, cosine, float32", 1.2),
    ]),
    ("6", "Governance", "Registry and observability", [
        ("AWS Agent Registry\nmanual approval", 1.1),
        ("ADOT aws-opentelemetry-distro ~=0.21.0\nCloudWatch Transaction Search", 1.8),
        ("AgentCore Evaluations\nTrajectoryExactOrderMatch", 1.3),
    ]),
]
ARCH_FLOWS = ["AG-UI events over HTTPS", "bearer token to token exchange", "tools/call with the delegated token",
              "memory reads and writes only through the Gateway", "traces, scores, registry state"]
ENFORCING = {"Cedar\ndefinition.cedar", "Guardrails suppressOutput\nDogwood Temporal\ndefinition.policy", "Automated Reasoning", "Step Functions HITL\npinned state machine"}


def fig_architecture(out: Path, png: bool) -> list[Path]:
    c = Canvas(16, 13.4)
    title_block(c, "AgentCore Shield: six-layer defense in depth", "Every tool call crosses the Gateway. Agents have no direct path to tools, memory, or the registry.")
    top, band_h, gap = 19.0, 14.2, 3.9
    left, right = 5.0, 146.0
    label_w = 31.0
    for i, (num, name, sub, chips) in enumerate(ARCH_LAYERS):
        y = top + i * (band_h + gap)
        c.rect(left, y, right - left, band_h, fc=NAVY_800, ec=NAVY_700, lw=1.2, r=1.0)
        c.rect(left, y, label_w, band_h, fc=BLUE, r=1.0, z=2)
        c.ax.add_patch(plt.Circle((left + 4.6, y + band_h / 2), 2.6, fc=ORANGE, ec="none", zorder=4))
        c.text(left + 4.6, y + band_h / 2, num, size=17, color=NAVY_950, weight="bold", ha="center", va="center", z=6)
        c.text(left + 8.6, y + band_h / 2 - 2.4, name, size=16, weight="bold")
        c.fit(left + 8.0, y + band_h / 2 + 0.2, label_w - 8.6, 5.6, sub, size=10, min_size=8, color=BLUE_PALE, align="left", pad=0.4)
        cx0, cx1 = left + label_w + 2.0, right - 2.0
        total = sum(w for _, w in chips)
        avail = (cx1 - cx0) - 1.6 * (len(chips) - 1)
        x = cx0
        for text, weight in chips:
            w = avail * weight / total
            enforcing = text in ENFORCING
            c.rect(x, y + 2.0, w, band_h - 4.0, fc=NAVY_900, ec=ORANGE if enforcing else BLUE_LIGHT, lw=1.6 if enforcing else 1.0, r=0.8, z=3)
            c.fit(x, y + 2.0, w, band_h - 4.0, text, size=11, min_size=8, pad=0.9)
            x += w + 1.6
        if i < len(ARCH_LAYERS) - 1:
            ya, yb = y + band_h + 0.35, y + band_h + gap - 0.35
            c.arrow(left + 15.5, ya, left + 15.5, yb, color=ORANGE, lw=2.0, ms=13)
            c.text(left + 18.5, (ya + yb) / 2, ARCH_FLOWS[i], size=9.5, color=MUTED)
    # fail-closed rail across layers 2 to 5
    y0 = top + 1 * (band_h + gap)
    y1 = top + 4 * (band_h + gap) + band_h
    c.rect(150.0, y0, 6.2, y1 - y0, fc=NAVY_900, ec=ORANGE, lw=1.6, r=1.0, z=2)
    c.text(153.1, (y0 + y1) / 2, "FAIL CLOSED   error, timeout, or missing configuration = deny", size=12, color=ORANGE, weight="bold", ha="center", va="center", rotation=90, z=6)
    footer(c, "Source: docs/PROJECT_CONTEXT.md. Generated by scripts/docs/generate_visuals.py.")
    return c.save(*FIGURES[1], out, png)


# ---------------------------------------------------------------------------------------------
# figure 2: OWASP coverage heatmap, derived from the scenario files
# ---------------------------------------------------------------------------------------------

LAYER_NAMES = ["Identity and transport", "Policy engine\nCedar, Dogwood", "Guardrails and output scrubbing", "Automated Reasoning",
               "Interceptors and input validation", "Memory defense\nTitan V2", "Org policy and fail-closed"]
RISK_CVE = {"ASI03": "CVE-2026-103956", "MCP01:2025": "CVE-2026-103957", "ASI07": "CVE-2026-103958", "MCP03:2025": "CVE-2025-54136", "MCP05:2025": "CVE-2025-6514"}


def layer_of(control: str) -> int:
    """Map a `shield_controls` entry to one of the seven control layers. Unknown entries fail loudly."""
    rules = [
        (0, ("gateway JWT authorizer", "sdk identity_from_headers", "sdk a2a_card_jws")),
        (1, ("policy-engine",)),
        (2, ("Bedrock Guardrails", "interceptor response-pii-scrubber")),
        (3, ("Automated Reasoning",)),
        (4, ("interceptor mcp-schema-pin-guard", "sdk safe_input", "run_request_chain")),
        (5, ("interceptor memory-poisoning-guard", "TitanV2DriftScorer")),
        (6, ("SCP ", "fail-closed:", "sdk session_lock")),
    ]
    for index, prefixes in rules:
        if control.startswith(prefixes):
            return index
    raise SystemExit(f"generate_visuals: shield_controls entry has no layer mapping: {control!r}. Add it to layer_of().")


def coverage_data() -> list[dict[str, Any]]:
    rows = []
    for path in sorted(SCENARIOS.glob("[am][sc][ip]*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if doc.get("schema") != "shield-redteam-scenario/1" or doc.get("catalog") == "findings":
            continue
        attacks = [c for c in doc["cases"] if c["kind"] == "attack"]
        counts: Counter[int] = Counter()
        for case in attacks:
            for layer in {layer_of(s) for s in case.get("shield_controls", [])}:
                counts[layer] += 1
        shares = [counts[i] / len(attacks) for i in range(7)]
        rows.append({"id": doc["risk_id"], "name": doc["risk_name"], "shares": shares, "attacks": len(attacks),
                     "library": str(doc.get("library_coverage", "")).startswith("covered"), "cve": RISK_CVE.get(doc["risk_id"], "")})
    if len(rows) != 20:
        raise SystemExit(f"generate_visuals: expected 20 risks in {SCENARIOS}, found {len(rows)}")
    return rows


def blend(c0: str, c1: str, t: float) -> tuple[float, float, float]:
    a = matplotlib.colors.to_rgb(c0)
    b = matplotlib.colors.to_rgb(c1)
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def fig_matrix(out: Path, png: bool) -> list[Path]:
    rows = coverage_data()
    c = Canvas(17, 13.4)
    title_block(c, "OWASP coverage matrix: 20 risks across 7 control layers", "Share of each risk's 50 attack cases (red-team/scenarios, mock mode) whose verdict engages the layer. Orange marks the primary boundary.")
    x_label, w_label = 5.0, 47.0
    x0, cw = 53.0, 12.2
    x_lib, w_lib = x0 + 7 * cw + 2.0, 11.0
    x_cve, w_cve = x_lib + w_lib + 1.5, 17.0
    y_head, rh = 17.0, 4.15
    for j, name in enumerate(LAYER_NAMES):
        c.fit(x0 + j * cw, y_head, cw, 11.2, name, size=10.5, min_size=8, weight="bold", pad=0.5)
    c.fit(x_lib, y_head, w_lib, 11.2, "Control-library artifact", size=10.5, min_size=8, weight="bold", pad=0.5)
    c.fit(x_cve, y_head, w_cve, 11.2, "CVE regression suite", size=10.5, min_size=8, weight="bold", pad=0.5)
    y = y_head + 12.0
    for n, row in enumerate(rows):
        if n == 10:
            y += 2.0
            c.ax.plot([x_label, x_cve + w_cve], [y - 1.0, y - 1.0], color=GRID, lw=1.0, zorder=2)
        label = f"{row['id'].replace(':2025', '')}  {row['name']}"
        c.fit(x_label, y, w_label, rh, label, size=10.5, min_size=8, align="left", pad=0.6)
        best = max(row["shares"])
        for j, share in enumerate(row["shares"]):
            cx = x0 + j * cw
            primary = share > 0 and abs(share - best) < 1e-9
            if share == 0:
                fc = NAVY_900
            elif primary:
                fc = blend(ORANGE_DARK, ORANGE, 0.5 + 0.5 * share)
            else:
                fc = blend(NAVY_700, BLUE, min(1.0, 0.25 + 0.9 * share))
            c.rect(cx + 0.25, y + 0.2, cw - 0.5, rh - 0.4, fc=fc, ec=NAVY_950 if share else GRID, lw=0.6, z=2)
            if share:
                c.text(cx + cw / 2, y + rh / 2, f"{round(share * 100):d}%" + ("  \u25cf" if primary else ""), size=10, color=NAVY_950 if primary else TEXT, weight="bold", ha="center", va="center", z=6)
        c.rect(x_lib + 0.25, y + 0.2, w_lib - 0.5, rh - 0.4, fc=blend(NAVY_700, BLUE, 0.7) if row["library"] else NAVY_900, ec=BLUE_LIGHT if row["library"] else ORANGE, lw=1.0, ls="-" if row["library"] else (0, (3, 2)), z=2)
        c.text(x_lib + w_lib / 2, y + rh / 2, "cited" if row["library"] else "gap", size=10, color=TEXT if row["library"] else ORANGE, weight="bold", ha="center", va="center", z=6)
        if row["cve"]:
            c.rect(x_cve + 0.25, y + 0.2, w_cve - 0.5, rh - 0.4, fc=NAVY_800, ec=ORANGE, lw=1.0, z=2)
            c.text(x_cve + w_cve / 2, y + rh / 2, row["cve"], size=9, color=ORANGE, weight="bold", ha="center", va="center", z=6)
        y += rh
    yl = y + 3.0
    c.rect(x_label, yl, 4.0, 2.4, fc=blend(ORANGE_DARK, ORANGE, 1.0), z=2)
    c.text(x_label + 5.0, yl + 1.2, "primary boundary: the layer that stops the most cases for this risk", size=10, color=MUTED)
    c.rect(x_label + 78.0, yl, 4.0, 2.4, fc=blend(NAVY_700, BLUE, 0.7), z=2)
    c.text(x_label + 83.0, yl + 1.2, "defense in depth: the layer engages in some cases", size=10, color=MUTED)
    c.rect(x_label + 130.0, yl, 4.0, 2.4, fc=NAVY_900, ec=GRID, lw=0.8, z=2)
    c.text(x_label + 135.0, yl + 1.2, "not engaged", size=10, color=MUTED)
    notes = ("Mock mode runs the repository's interceptors and SDK checks for real and models Cedar/Dogwood, Guardrails, and Automated Reasoning from control-library/. "
             "'gap' means no control-library file cites the risk; runtime code covers it.")
    c.fit(x_label, yl + 4.0, 160.0, 6.0, notes, size=10, min_size=8, color=MUTED, align="left", pad=0.2)
    footer(c, "Source: red-team/scenarios/*.yaml, control-library/catalog.yaml. Lists: owasp-asi-2026.v1 (Dec 2025), owasp-mcp-2025-beta.v1 (Beta).")
    return c.save(*FIGURES[2], out, png)


# ---------------------------------------------------------------------------------------------
# figures 3 and 4: numbers from visual_inputs.json
# ---------------------------------------------------------------------------------------------

def credit_model(inp: dict[str, Any]) -> dict[str, Any]:
    k = inp["kiro_credits"]
    budget, days, units = k["budget_credits"]["value"], k["days"]["value"], k["planned_work_units"]["value"]
    models = k["models"]
    if abs(sum(m["share"] for m in models) - 1.0) > 1e-9:
        raise SystemExit("generate_visuals: model shares must sum to 1.0")
    effective = sum(m["share"] * m["multiplier"] for m in models)
    per_model = [{**m, "credits": units * m["share"] * m["multiplier"]} for m in models]
    planned = sum(m["credits"] for m in per_model)
    buffer = budget - planned
    sol = next(m for m in models if m["key"] == "sol")
    long_share = k["counterfactual_long_context_share"]["value"]
    sol_short = units * sol["multiplier"]
    sol_cliff = units * (sol["multiplier"] * (1 - long_share) + sol["long_context_multiplier"] * long_share)
    claims = inp["claims"]
    if round(effective, 2) != claims["effective_multiplier"]:
        raise SystemExit(f"generate_visuals: effective multiplier is {effective:.4f}, the brief states {claims['effective_multiplier']}. Edit the model shares in visual_inputs.json.")
    if round(buffer / budget * 100, 1) != claims["buffer_percent"]:
        raise SystemExit(f"generate_visuals: buffer is {buffer / budget * 100:.2f}%, the brief states {claims['buffer_percent']}%. Edit planned_work_units in visual_inputs.json.")
    return {"budget": budget, "days": days, "units": units, "effective": effective, "per_model": per_model, "planned": planned,
            "buffer": buffer, "buffer_pct": buffer / budget * 100, "sol_short": sol_short, "sol_cliff": sol_cliff,
            "sol_mean": sol_cliff / units, "long_share": long_share, "sol": sol,
            "exhaust_short": budget / (sol_short / days), "exhaust_cliff": budget / (sol_cliff / days), "threshold": k["context_threshold_tokens"]["value"]}


def fig_credits(out: Path, png: bool) -> list[Path]:
    m = credit_model(load_inputs())
    c = Canvas(16, 9.6)
    title_block(c, "Kiro credit plan: 8,000 credits over 60 days", f"Model routing keeps the effective multiplier at {m['effective']:.2f}x. Sending every request to GPT-5.6 Sol would need {m['sol_cliff'] / m['budget']:.1f}x the budget.")
    # left: planned credits by model
    ax = c.fig.add_axes([0.215, 0.30, 0.26, 0.43])
    style_axes(ax, "x")
    pm = list(reversed(m["per_model"]))
    ys = range(len(pm))
    bars = ax.barh(list(ys), [p["credits"] for p in pm], color=[ORANGE if p["key"] == "sol" else BLUE for p in pm], height=0.62, edgecolor=NAVY_950)
    ax.set_yticks(list(ys), [p["label"] for p in pm], color=TEXT, fontsize=11)
    ax.set_xlabel("credits spent over 60 days", color=MUTED, fontsize=11)
    ax.set_xlim(0, max(p["credits"] for p in pm) * 1.75)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    for bar, p in zip(bars, pm, strict=True):
        ax.text(bar.get_width() + max(q["credits"] for q in pm) * 0.02, bar.get_y() + bar.get_height() / 2,
                f"{p['credits']:,.0f}  ({p['share'] * 100:.0f}%, {p['multiplier']:g}x)", va="center", color=TEXT, fontsize=10)
    c.text(5.0, 19.0, "Planned credits by model", size=14, weight="bold")
    c.text(5.0, 22.6, "credits = work units x share of work x multiplier", size=10.5, color=MUTED)
    # right: cumulative burn
    ax2 = c.fig.add_axes([0.58, 0.30, 0.385, 0.43])
    style_axes(ax2, "both")
    days = list(range(m["days"] + 1))
    ax2.plot(days, [m["planned"] * d / m["days"] for d in days], color=BLUE, lw=3.0, label=f"Routed plan: {m['planned']:,.0f} credits by day {m['days']}")
    cap_day = min(m["exhaust_cliff"], m["days"])
    d_s = [d for d in days if d <= m["exhaust_short"] + 1]
    ax2.plot(d_s, [m["sol_short"] * d / m["days"] for d in d_s], color=ORANGE, lw=2.4, ls="--", label=f"All Sol, requests up to {m['threshold'] // 1000}K tokens ({m['sol']['multiplier']:g}x)")
    d_c = [d for d in days if d <= cap_day + 1]
    ax2.plot(d_c, [m["sol_cliff"] * d / m["days"] for d in d_c], color=ORANGE, lw=3.0, label=f"All Sol, {m['long_share'] * 100:.0f}% of requests over {m['threshold'] // 1000}K ({m['sol']['long_context_multiplier']:g}x)")
    ax2.axhline(m["budget"], color=TEXT, lw=1.6)
    ax2.text(1, m["budget"] * 1.03, f"Budget: {m['budget']:,.0f} credits", color=TEXT, fontsize=10.5, va="bottom")
    ax2.plot([m["exhaust_cliff"]], [m["budget"]], marker="o", color=ORANGE, ms=9, zorder=6)
    ax2.annotate(f"Budget gone on day {m['exhaust_cliff']:.0f}", (m["exhaust_cliff"], m["budget"]), xytext=(m["exhaust_cliff"] + 3, m["budget"] * 1.7), color=ORANGE, fontsize=11, fontweight="bold",
                 arrowprops={"arrowstyle": "-", "color": ORANGE, "lw": 1.2})
    ax2.set_xlim(0, m["days"])
    ax2.set_ylim(0, m["budget"] * 3.3)
    ax2.set_xlabel("day", color=MUTED, fontsize=11)
    ax2.set_ylabel("cumulative credits", color=MUTED, fontsize=11)
    ax2.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    leg = ax2.legend(loc="upper right", frameon=False, fontsize=9.5, labelcolor=TEXT)
    for t in leg.get_texts():
        t.set_color(TEXT)
    c.text(88.0, 19.0, "Cumulative burn", size=14, weight="bold")
    c.text(88.0, 22.6, "Routed plan against all-Sol, with and without the long-context step", size=10.5, color=MUTED)
    # key numbers
    facts = [(f"{m['effective']:.2f}x", "effective multiplier"), (f"{m['planned']:,.0f}", "credits planned"), (f"{m['buffer']:,.0f} ({m['buffer_pct']:.1f}%)", "unspent buffer"),
             (f"{m['sol_cliff']:,.0f}", f"credits if all Sol ({m['sol_cliff'] / m['budget']:.1f}x budget)")]
    x = 5.0
    for big, small in facts:
        c.rect(x, 78.6, 36.5, 8.6, fc=NAVY_800, ec=NAVY_700, r=0.8, z=2)
        c.fit(x, 78.8, 36.5, 4.6, big, size=17, min_size=11, weight="bold", color=ORANGE if "Sol" in small else TEXT)
        c.fit(x, 83.0, 36.5, 4.0, small, size=10, min_size=8, color=MUTED)
        x += 38.5
    c.fit(5.0, 88.0, 150.0, 4.2, "Plan inputs: the credit grant, the model mix, and the 10% long-context share are assumptions. Multipliers are from kiro.dev/docs/models/available-models.", size=9.5, min_size=8, color=MUTED, align="left", pad=0.3)
    footer(c, "Inputs and basis tags: scripts/docs/visual_inputs.json. Multipliers: Haiku 5.5 0.06x, Luna 0.6x, Sonnet 5.5 1.3x, Opus 5.5 2.0x, Sol 4.4x (8.8x above 272K).")
    return c.save(*FIGURES[3], out, png)


def finops_model(inp: dict[str, Any]) -> dict[str, Any]:
    f = inp["aws_finops"]
    base, idle = f["opensearch_baseline_monthly_usd"]["value"], f["scale_to_zero_monthly_usd"]["value"]
    credit, months = f["credit_usd"]["value"], f["months"]["value"]
    session = f["live_session_usd"]["value"]
    demo = session * f["sessions_per_demo"]["value"]
    drop = (1 - idle / base) * 100
    if drop < inp["claims"]["idle_cost_drop_at_least_percent"]:
        raise SystemExit(f"generate_visuals: idle cost drop is {drop:.1f}%, the brief states at least {inp['claims']['idle_cost_drop_at_least_percent']}%")
    ws = f["workshop"]
    alloc = [
        ("Scale-to-zero stack, idle for 12 months", idle * months, "declared"),
        (f"{ws['sessions']} workshops at the ${ws['cap_usd_each']} cap", ws["sessions"] * ws["cap_usd_each"], "assumption"),
        ("Live benchmarks and red team (spend cap)", f["live_benchmarks_cap_usd"]["value"], "assumption"),
        (f"{f['demo_count']['value']} live demos at {fmt_usd(round(demo, 3))}", f["demo_count"]["value"] * demo, "derived"),
    ]
    reserve = credit - sum(a[1] for a in alloc)
    alloc.append(("Unallocated reserve", reserve, "derived"))
    return {"base": base, "idle": idle, "credit": credit, "months": months, "session": session, "demo": demo, "drop": drop,
            "runway": credit / base, "alloc": alloc, "break_even": (base - idle) / session, "ws": ws}


def fig_finops(out: Path, png: bool) -> list[Path]:
    m = finops_model(load_inputs())
    W, H = 16.0, 11.6
    c = Canvas(W, H)
    title_block(c, "AWS FinOps: $4,000 credit runway and post-credit TCO", f"Scale-to-zero cuts the idle bill by {m['drop']:.1f}%: {fmt_usd(m['base'])} a month for the OpenSearch Serverless baseline, {fmt_usd(m['idle'])} for S3 Vectors with Runtime v2 scale-to-zero.")

    def panel(l, top, w, h):
        """Axes with its left edge and top edge given in drawing units (top measured from the top of the figure)."""
        return c.fig.add_axes([l / (W * 10), 1 - (top + h * 10) / (H * 10), w / (W * 10), h / H])

    # A: monthly idle cost
    c.text(12.0, 19.0, "A. Idle cost per month", size=13.5, weight="bold")
    ax = panel(12.0, 25.0, 64.0, 2.7)
    style_axes(ax, "y")
    bars = ax.bar(["OpenSearch Serverless\nbaseline", "S3 Vectors + Runtime v2\nscale-to-zero"], [m["base"], m["idle"]], color=[BLUE, ORANGE], width=0.5, edgecolor=NAVY_950)
    ax.set_yscale("log")
    ax.set_ylim(1, 8000)
    ax.set_ylabel("USD per month, log scale", color=MUTED, fontsize=10.5)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"${v:,.0f}"))
    for bar, v in zip(bars, [m["base"], m["idle"]], strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, v * 1.25, f"${v:,.2f}", ha="center", color=TEXT, fontsize=13, fontweight="bold")
    ax.tick_params(axis="x", labelsize=10.5)
    # B: credit runway
    c.text(91.0, 19.0, "B. Cumulative idle spend against the credit", size=13.5, weight="bold")
    ax = panel(91.0, 25.0, 64.0, 2.7)
    style_axes(ax, "both")
    xs = [i / 4 for i in range(m["months"] * 4 + 1)]
    ax.plot(xs, [min(m["base"] * x, m["credit"] * 1.5) for x in xs], color=BLUE, lw=3.0, label="OpenSearch baseline")
    ax.plot(xs, [m["idle"] * x for x in xs], color=ORANGE, lw=3.0, label="Scale-to-zero, idle")
    ax.axhline(m["credit"], color=TEXT, lw=1.5)
    ax.text(0.2, m["credit"] * 1.04, f"${m['credit']:,.0f} credit", color=TEXT, fontsize=10.5, va="bottom")
    ax.plot([m["runway"]], [m["credit"]], marker="o", color=BLUE_LIGHT, ms=9, zorder=6)
    ax.annotate(f"Baseline spends the credit\nin {m['runway']:.1f} months", (m["runway"], m["credit"]), xytext=(m["runway"] + 1.6, m["credit"] * 0.55), color=BLUE_LIGHT, fontsize=10.5, fontweight="bold",
                arrowprops={"arrowstyle": "-", "color": BLUE_LIGHT, "lw": 1.2})
    ax.annotate(f"${m['idle'] * m['months']:,.2f} after 12 months", (m["months"], m["idle"] * m["months"]), xytext=(5.0, 900), color=ORANGE, fontsize=10.5, fontweight="bold",
                arrowprops={"arrowstyle": "-", "color": ORANGE, "lw": 1.2})
    ax.set_xlim(0, m["months"])
    ax.set_ylim(0, m["credit"] * 1.25)
    ax.set_xlabel("month", color=MUTED, fontsize=10.5)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"${v:,.0f}"))
    ax.legend(loc="upper right", frameon=False, fontsize=10, labelcolor=TEXT)
    # C: allocation
    c.text(5.0, 60.0, "C. Proposed allocation of the $4,000 credit", size=13.5, weight="bold")
    c.text(5.0, 63.4, "orange: declared   blue: derived   hatched: planning assumption", size=9.5, color=MUTED)
    ax = panel(33.0, 68.0, 46.0, 2.7)
    style_axes(ax, "x")
    labels = ["\n".join(textwrap.wrap(a[0], 24)) for a in m["alloc"]][::-1]
    vals = [a[1] for a in m["alloc"]][::-1]
    basis = [a[2] for a in m["alloc"]][::-1]
    colors = [ORANGE if b == "declared" else BLUE if b == "derived" else NAVY_700 for b in basis]
    bars = ax.barh(range(len(vals)), vals, color=colors, height=0.62, edgecolor=BLUE_LIGHT, lw=1.0)
    for bar, b in zip(bars, basis, strict=True):
        if b == "assumption":
            bar.set_hatch("//")
    ax.set_yticks(range(len(vals)), labels, color=TEXT, fontsize=9.5)
    ax.set_xscale("symlog", linthresh=50)
    ax.set_xlim(0, 12000)
    ax.set_xticks([0, 100, 1000, 4000])
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"${v:,.0f}"))
    for bar, v in zip(bars, vals, strict=True):
        ax.text(max(v, 1) * 1.25 if v > 50 else v + 12, bar.get_y() + bar.get_height() / 2, fmt_usd(v), va="center", color=TEXT, fontsize=10, fontweight="bold")
    # D: post-credit TCO
    c.text(91.0, 60.0, "D. Post-credit monthly TCO", size=13.5, weight="bold")
    c.text(91.0, 63.4, f"Assumes the baseline has the same per-session cost ({fmt_usd(m['session'])}), so it is a lower bound.", size=9.5, color=MUTED)
    ax = panel(91.0, 68.0, 64.0, 2.7)
    style_axes(ax, "both")
    sessions = [i * 1000 for i in range(61)]
    ax.plot(sessions, [m["idle"] + s * m["session"] for s in sessions], color=ORANGE, lw=3.0, label="Scale-to-zero: idle + sessions")
    ax.axhline(m["base"], color=BLUE, lw=3.0, label="OpenSearch baseline (flat)")
    ax.plot([m["break_even"]], [m["base"]], marker="o", color=TEXT, ms=8, zorder=6)
    ax.annotate(f"Break-even at about {m['break_even']:,.0f}\nlive sessions a month", (m["break_even"], m["base"]), xytext=(2500, 1750), color=TEXT, fontsize=10.5, fontweight="bold",
                arrowprops={"arrowstyle": "-", "color": TEXT, "lw": 1.2})
    ax.set_xlim(0, 60000)
    ax.set_ylim(0, 2200)
    ax.set_xlabel("live 10-turn sessions per month", color=MUTED, fontsize=10.5)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1000:.0f}k"))
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"${v:,.0f}"))
    ax.legend(loc="lower right", frameon=False, fontsize=10, labelcolor=TEXT)
    # unit costs strip
    c.rect(5.0, 104.0, 150.0, 6.0, fc=NAVY_800, ec=NAVY_700, r=0.8, z=2)
    strip = (f"Per session: live 10-turn {fmt_usd(m['session'])}   |   conference demo (two sessions) {fmt_usd(round(m['demo'], 3))}   |   offline VCR $0.00   |   "
             f"workshop: {m['ws']['builders']} builders under ${m['ws']['cap_usd_each']} is ${m['ws']['cap_usd_each'] / m['ws']['builders']:.2f} each")
    c.fit(5.0, 104.0, 150.0, 6.0, strip, size=11, min_size=8, color=TEXT, pad=0.6)
    footer(c, "Declared figures: docs/PROJECT_CONTEXT.md section 6 (targets, not billing data). Credit, caps, and counts: scripts/docs/visual_inputs.json.")
    return c.save(*FIGURES[4], out, png)

# ---------------------------------------------------------------------------------------------
# figure 5: roadmap
# ---------------------------------------------------------------------------------------------

def fig_roadmap(out: Path, png: bool) -> list[Path]:
    r = load_inputs()["roadmap"]
    c = Canvas(17, 12.6)
    title_block(c, "Roadmap: 9-week build sprint and 12-month launch", "Planned schedule, not a commit history. Event dates depend on accepted talks and the event calendars.")
    # sprint lane
    weeks = r["sprint_weeks"]
    xl, xg, wg = 5.0, 78.0, 160.0 - 78.0
    cw = wg / weeks
    y0 = 19.0
    c.text(xl, y0 + 1.5, "Lane 1: build sprint to the first release (60 days)", size=14, weight="bold")
    y = y0 + 5.0
    for wk in range(weeks):
        c.rect(xg + wk * cw + 0.2, y, cw - 0.4, 3.4, fc=NAVY_800, z=2)
        c.text(xg + wk * cw + cw / 2, y + 1.7, f"W{wk + 1}", size=10.5, color=BLUE_PALE, weight="bold", ha="center", va="center", z=6)
    y += 4.4
    rh = 3.9
    for ph in r["sprint_phases"]:
        c.fit(xl, y, xg - xl - 1.0, rh, ph["label"], size=10.5, min_size=8, align="left", pad=0.3)
        for wk in range(weeks):
            c.rect(xg + wk * cw + 0.2, y + 0.3, cw - 0.4, rh - 0.6, fc=NAVY_900, ec=GRID, lw=0.5, z=1)
        c.rect(xg + (ph["start"] - 1) * cw + 0.3, y + 0.3, (ph["end"] - ph["start"]) * cw - 0.6, rh - 0.6, fc=BLUE if ph["end"] <= weeks else ORANGE, z=3, r=0.4)
        y += rh
    ms_x = xg + weeks * cw - cw / 2
    ym = y + 3.4
    c.ax.add_patch(Polygon([[ms_x, ym - 2.2], [ms_x + 2.2, ym], [ms_x, ym + 2.2], [ms_x - 2.2, ym]], closed=True, fc=ORANGE, ec=NAVY_950, zorder=6))
    c.text(ms_x - 3.4, ym, "first release (not tagged)", size=13, color=ORANGE, weight="bold", ha="right", va="center")
    ylane2 = ym + 9.0
    c.arrow(ms_x, ym + 2.6, ms_x, ylane2 - 1.6, color=ORANGE, lw=2.2, ms=14)
    # launch lane
    months = r["launch_months"]
    wm = 160.0 - xg
    cm = wm / months
    c.text(xl, ylane2, "Lane 2: 12-month launch", size=14, weight="bold")
    y = ylane2 + 3.6
    for mo in range(months):
        c.rect(xg + mo * cm + 0.2, y, cm - 0.4, 3.4, fc=NAVY_800, z=2)
        c.text(xg + mo * cm + cm / 2, y + 1.7, f"M{mo + 1}", size=10.5, color=BLUE_PALE, weight="bold", ha="center", va="center", z=6)
    y += 4.4
    th = 5.2
    for track in r["launch_tracks"]:
        c.fit(xl, y, xg - xl - 1.0, th, track["label"], size=10.5, min_size=8, align="left", pad=0.3)
        for mo in range(months):
            c.rect(xg + mo * cm + 0.2, y + 0.3, cm - 0.4, th - 0.6, fc=NAVY_900, ec=GRID, lw=0.5, z=1)
        for item in track["items"]:
            cx = xg + (item["month"] - 1) * cm
            wide = len(item["text"]) > 3
            iw = cm * item.get("span", 1) - 1.0
            c.rect(cx + 0.5, y + 0.7, iw, th - 1.4, fc=ORANGE if wide else BLUE, z=3, r=0.5)
            if wide:
                c.fit(cx + 0.5, y + 0.7, iw, th - 1.4, item["text"], size=9.5, min_size=7.5, color=NAVY_950, weight="bold", pad=0.2)
            else:
                c.text(cx + cm / 2, y + th / 2, item["text"], size=10.5, color=TEXT, weight="bold", ha="center", va="center", z=6)
        y += th
    c.fit(xl, y + 1.5, 150.0, 5.0, "Registry and package submissions: Kiro registry, PyPI strands-agentcore-shield, awesome-kiro, awesome-strands-agents. Builder Center parts and Build-Alongs are one per month at the start; Summit and re:Invent boxes are targets, not bookings.", size=10, min_size=8, color=MUTED, align="left", pad=0.2)
    footer(c, "Plan inputs: scripts/docs/visual_inputs.json (basis: assumption). Spec history: .kiro/specs/.")
    return c.save(*FIGURES[5], out, png)


BUILDERS = {1: fig_architecture, 2: fig_matrix, 3: fig_credits, 4: fig_finops, 5: fig_roadmap}


def generate(out: Path, only: list[int] | None, png: bool = True) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for number, builder in BUILDERS.items():
        if only and number not in only:
            continue
        written += builder(out, png)
    return written


def check(only: list[int] | None) -> int:
    """Regenerate into a temp dir and compare the SVGs byte for byte with docs/assets/. PNGs are compared by existence."""
    stale: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        generate(Path(tmp), only, png=False)
        for number, (name, _) in FIGURES.items():
            if only and number not in only:
                continue
            fresh, committed = Path(tmp) / f"{name}.svg", ASSETS / f"{name}.svg"
            if not committed.is_file() or committed.read_bytes() != fresh.read_bytes():
                stale.append(f"{name}.svg")
            if not (ASSETS / f"{name}.png").is_file():
                stale.append(f"{name}.png")
    if stale:
        print("stale or missing: " + ", ".join(stale) + "\nrun: uv run python scripts/docs/generate_visuals.py", file=sys.stderr)
        return 1
    print("docs/assets is up to date")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=ASSETS)
    parser.add_argument("--only", type=int, nargs="+", choices=sorted(FIGURES))
    parser.add_argument("--check", action="store_true", help="fail if the committed SVGs differ from a fresh render")
    args = parser.parse_args(argv)
    if args.check:
        return check(args.only)
    for path in generate(args.out, args.only):
        print(f"wrote {path.relative_to(REPO) if path.is_relative_to(REPO) else path} ({path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    math.isfinite(0)  # keeps the math import honest for static checkers
    raise SystemExit(main())
