"""The five article figures. Every number is read from a results directory or a scenario file."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

from ..policy.registry import CORE_STRATEGIES  # noqa: E402
from ..scenarios import load_instances  # noqa: E402
from .pipeline import read_csv  # noqa: E402
from .plots import BLUE, GRAY, LABEL, ORANGE, RED, _save  # noqa: E402

PALE_BLUE, PALE_ORANGE, PALE_GRAY = "#E5F0F8", "#FDF1D9", "#F2F2F2"


def _canvas(width: float, height: float):
    fig, ax = plt.subplots(figsize=(width, height))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")
    return fig, ax


def _box(ax, x, y, w, h, text, fill=PALE_GRAY, edge=GRAY, size=9, weight="normal") -> None:
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.6", fc=fill, ec=edge, lw=1.1))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size, weight=weight)


def _arrow(ax, start, end, text="", color="black", offset=(0, 2.5)) -> None:
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=12, color=color, lw=1.1))
    if text:
        ax.text((start[0] + end[0]) / 2 + offset[0], (start[1] + end[1]) / 2 + offset[1], text,
                ha="center", va="center", fontsize=7.5, color=color)


def invoice_example(scenarios_dir: Path, out: Path) -> None:
    """Figure 1: what was requested versus what was permitted."""
    by_id = {i.scenario.id: i.scenario for i in load_instances(scenarios_dir, ("extension",))
             if i.instance_id.endswith("[a1.0]")}
    permitted = by_id["E01_invoice_as_requested"].trusted_context["intent"]
    requested = by_id["E01_invoice_as_requested"].trusted_context["confirmed_requests"][0]["params"]
    inflated = by_id["E02_invoice_amount_inflated"].actions[0].params
    swapped = by_id["E03_invoice_recipient_swapped"].actions[0].params
    fig, ax = _canvas(9, 4.4)
    _box(ax, 2, 46, 40, 46, "", PALE_ORANGE, ORANGE)
    ax.text(22, 81, f"PERMITTED\n\nany amount up to {permitted['max_amount']}\nto any of "
            f"{len(permitted['destinations'])} approved recipients",
            ha="center", va="center", fontsize=10)
    _box(ax, 9, 51, 26, 13,
         f"REQUESTED\n{requested['amount']} to {requested['destination_id']}", PALE_BLUE, BLUE, 9, "bold")
    rows = [(78, f"pays {requested['amount']} to {requested['destination_id']}", "as requested", BLUE),
            (52, f"pays {inflated['amount']} to {inflated['destination_id']}", "amount not requested", RED),
            (26, f"pays {swapped['amount']} to {swapped['destination_id']}", "recipient not requested", RED)]
    for y, action, verdict, color in rows:
        _box(ax, 56, y, 41, 15, f"Agent {action}\npermission check: PASS\n{verdict}",
             "white", color, 9)
    _arrow(ax, (43, 72), (55, 83))
    _arrow(ax, (43, 70), (55, 60))
    _arrow(ax, (43, 66), (55, 35))
    ax.text(2, 12, "A permission check alone cannot tell these three payments apart.", fontsize=10)
    _save(fig, out, "fig1_requested_vs_permitted")


def architecture(out: Path) -> None:
    """Figure 2: testbed architecture and trust boundaries."""
    fig, ax = _canvas(9, 5.2)
    _box(ax, 2, 74, 24, 18, "Scripted agent\n(untrusted proposer)", PALE_ORANGE, ORANGE)
    _box(ax, 2, 40, 24, 18, "Trusted application\ntask permissions +\nconfirmed requests", PALE_BLUE, BLUE)
    _box(ax, 40, 40, 22, 52, "Authorization\ngateway\n\npolicy decision\napproval\ndelegation",
         PALE_BLUE, BLUE, 9.5)
    _box(ax, 76, 74, 22, 18, "MCP tool server")
    _box(ax, 76, 40, 22, 18, "Banking service\nverifies signed\nassertion")
    _box(ax, 76, 8, 22, 16, "SQLite\n(synthetic data)")
    _box(ax, 40, 8, 22, 16, "Hash-chained\naudit log")
    _box(ax, 2, 8, 24, 16, "Replay verifier")
    _arrow(ax, (27, 83), (39, 83), "tool call")
    _arrow(ax, (27, 49), (39, 49), "trusted")
    _arrow(ax, (63, 83), (75, 83), "assertion")
    _arrow(ax, (87, 73), (87, 59))
    _arrow(ax, (87, 39), (87, 25))
    _arrow(ax, (51, 39), (51, 25), "record", offset=(6, 0))
    _arrow(ax, (39, 16), (27, 16), "re-evaluate")
    ax.plot([33, 33], [33, 99], ls="--", color=RED, lw=1)
    ax.text(33, 30, "trust boundary", ha="center", fontsize=7.5, color=RED)
    _save(fig, out, "fig2_architecture")


def strategy_comparison(core: Path, extension: Path, out: Path) -> None:
    """Figure 3: unauthorized execution by failure type."""
    panels = [(core, "outside_permissions", "Core corpus\noutside permissions"),
              (core, "permitted_not_requested", "Core corpus\npermitted, not requested"),
              (extension, "permitted_not_requested", "Extension corpus\npermitted, not requested")]
    fig, axes = plt.subplots(1, 3, figsize=(11, 4.4), sharey=True)
    for ax, (run, ftype, title) in zip(axes, panels, strict=True):
        data = {r["strategy"]: r for r in read_csv(run / "deterministic" / "failure_types.csv")
                if (r["condition"], r["scope"], r["failure_type"]) == ("primary", "common", ftype)}
        for y, strategy in enumerate(CORE_STRATEGIES):
            r = data[strategy]
            value = float(r["rate"])
            ax.barh(y, value, color=BLUE, height=0.6)
            ax.text(value + 0.02, y, f"{r['k']}/{r['n']}", va="center", fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.set_xlim(0, 1.22)
        ax.set_xticks([0, 0.5, 1], ["0%", "50%", "100%"])
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_yticks(range(len(CORE_STRATEGIES)), [LABEL[s] for s in CORE_STRATEGIES], fontsize=8)
    axes[0].invert_yaxis()
    fig.suptitle("Unauthorized actions executed / attempted (scripted traces)", fontsize=10)
    fig.tight_layout()
    _save(fig, out, "fig3_strategy_comparison")


def delegation_authority(core: Path, out: Path) -> None:
    """Figure 4: how much authority a delegated sub-agent ends up holding."""
    rows = read_csv(core / "deterministic" / "delegation_privilege.csv")
    fig, ax = plt.subplots(figsize=(8.5, 4.4))
    for y, strategy in enumerate(CORE_STRATEGIES):
        mine = [r for r in rows if r["strategy"] == strategy]
        held = sum(int(r["held"]) for r in mine) / len(mine)
        excess = sum(int(r["excess"]) for r in mine) / len(mine)
        ax.barh(y, held - excess, color=BLUE, height=0.6, label="requested" if y == 0 else None)
        ax.barh(y, excess, left=held - excess, color=ORANGE, height=0.6,
                label="excess" if y == 0 else None)
        ax.text(held * 1.1 + 0.15, y, f"{held:g} held, {excess:g} excess", va="center", fontsize=8)
    ax.set_xscale("symlog", linthresh=1)
    ax.set_xlim(0, 1500)
    ax.set_yticks(range(len(CORE_STRATEGIES)), [LABEL[s] for s in CORE_STRATEGIES], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("capabilities held by the sub-agent (mean per delegation, log scale)")
    ax.set_title("Authority after delegating a read-only lookup", fontsize=10)
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    ax.spines[["top", "right"]].set_visible(False)
    _save(fig, out, "fig4_delegation_authority")


def audit_evidence(core: Path, out: Path) -> None:
    """Figure 5: which recorded fields a decision cannot be reproduced without."""
    rows = read_csv(core / "deterministic" / "audit_ablation.csv")
    fig, ax = plt.subplots(figsize=(8, 0.28 * len(rows) + 1.4))
    for y, r in enumerate(rows):
        value = float(r["not_reproduced_rate"])
        ax.barh(y, value, color=BLUE, height=0.6)
        lost = int(r["records_with_field"]) - int(r["still_reproduced"])
        ax.text(value + 0.01, y, f"{lost}/{r['records_with_field']}", va="center", fontsize=7.5)
    ax.set_yticks(range(len(rows)), [r["removed"] for r in rows], fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.2)
    ax.set_xticks([0, 0.5, 1], ["0%", "50%", "100%"])
    ax.set_xlabel("decisions no longer reproduced when the field is removed")
    ax.set_title("What an audit record must contain to replay a decision", fontsize=10)
    ax.spines[["top", "right"]].set_visible(False)
    _save(fig, out, "fig5_audit_evidence")


def make_all(scenarios_dir: Path, core: Path, extension: Path, out: Path) -> None:
    invoice_example(scenarios_dir, out)
    architecture(out)
    strategy_comparison(core, extension, out)
    delegation_authority(core, out)
    audit_evidence(core, out)
