// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { HitlApprovalCard, isApprovalSurface } from "@/components/a2ui/HitlApprovalCard";
import { SurfaceRenderer } from "@/components/a2ui/SurfaceRenderer";
import { parseSurfaceContent } from "@/lib/a2ui/parser";

import { approvalContent, content, SURFACE_ID } from "./fixtures";

afterEach(cleanup);

describe("SurfaceRenderer", () => {
  it("renders catalog components as text only", () => {
    const surface = parseSurfaceContent(
      content(
        [
          { id: "root", component: "Card", title: "Verdict", children: ["t", "b"] },
          { id: "t", component: "Text", text: { "@path": "/summary" }, variant: "mono" },
          { id: "b", component: "Badge", label: "DENY", tone: "danger" },
        ],
        { "/summary": "Cedar denied finance-tools___process_refund" },
      ),
    );
    const { container } = render(<SurfaceRenderer surface={surface} />);
    expect(screen.getByText("Verdict").tagName).toBe("H3");
    expect(screen.getByText("Cedar denied finance-tools___process_refund").tagName).toBe("P");
    expect(screen.getByText("DENY").tagName).toBe("SPAN");
    expect(container.querySelectorAll("script, img, iframe, a, [style]")).toHaveLength(0);
  });

  it("renders nothing for a deleted surface", () => {
    const surface = parseSurfaceContent({ version: "1.0", messages: [{ deleteSurface: { surfaceId: "s" } }] });
    const { container } = render(<SurfaceRenderer surface={surface} />);
    expect(container.innerHTML).toBe("");
  });

  it("disables buttons when no action handler is given", () => {
    render(<SurfaceRenderer surface={parseSurfaceContent(approvalContent())} />);
    expect((screen.getByText("Approve") as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("HitlApprovalCard", () => {
  const surface = parseSurfaceContent(approvalContent());

  it("is detected by the server-verified diff binding", () => {
    expect(isApprovalSurface(surface)).toBe(true);
    const plain = parseSurfaceContent(content([{ id: "root", component: "Text", text: "x" }]));
    expect(isApprovalSurface(plain)).toBe(false);
  });

  it("shows the server-verified diff and dispatches approve and reject", () => {
    const onDecision = vi.fn();
    render(<HitlApprovalCard surface={surface} pending decided={null} onDecision={onDecision} />);
    const table = screen.getByTestId("a2ui-difftable");
    expect(table.textContent).toContain("refunded");
    expect(table.textContent).toContain("0.00 USD");
    expect(table.textContent).toContain("900.00 USD");
    fireEvent.click(screen.getByText("Approve"));
    fireEvent.click(screen.getByText("Reject"));
    expect(onDecision.mock.calls).toEqual([
      ["hitl.approve", SURFACE_ID],
      ["hitl.reject", SURFACE_ID],
    ]);
  });

  it("locks the buttons once a decision is sent or when nothing is pending", () => {
    const onDecision = vi.fn();
    const { rerender } = render(<HitlApprovalCard surface={surface} pending decided="hitl.reject" onDecision={onDecision} />);
    fireEvent.click(screen.getByText("Approve"));
    expect(onDecision).not.toHaveBeenCalled();
    expect(screen.getByTestId("hitl-decision").textContent).toContain("rejected");
    rerender(<HitlApprovalCard surface={surface} pending={false} decided={null} onDecision={onDecision} />);
    fireEvent.click(screen.getByText("Approve"));
    expect(onDecision).not.toHaveBeenCalled();
  });
});
