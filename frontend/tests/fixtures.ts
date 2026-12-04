import { CATALOG_ID } from "@/lib/a2ui/catalog";

export const SURFACE_ID = "approval-0f9c3a1e-1b2d-4c3e-8f4a-5b6c7d8e9f01";

/** Build A2UI 1.0 snapshot content: createSurface, updateComponents, then one updateDataModel per entry. */
export function content(components: unknown[], data: Record<string, unknown> = {}, surfaceId = SURFACE_ID): Record<string, unknown> {
  return {
    version: "1.0",
    messages: [
      { version: "1.0", createSurface: { surfaceId, catalogId: CATALOG_ID } },
      { version: "1.0", updateComponents: { surfaceId, components } },
      ...Object.entries(data).map(([path, value]) => ({ version: "1.0", updateDataModel: { surfaceId, path, value } })),
    ],
  };
}

export const approvalComponents = (): unknown[] => [
  { id: "root", component: "Card", title: "Approve refund?", children: ["why", "diff", "actions"] },
  { id: "why", component: "Text", text: "Requested after triage.", variant: "caption" },
  { id: "diff", component: "DiffTable", rows: { "@path": "/serverVerifiedDiff" } },
  { id: "actions", component: "Row", children: ["approve", "reject"] },
  { id: "approve", component: "Button", label: "Approve", action: "hitl.approve", style: "primary" },
  { id: "reject", component: "Button", label: "Reject", action: "hitl.reject", style: "danger" },
];

export const approvalData = (): Record<string, unknown> => ({
  "/serverVerifiedDiff": [{ field: "refunded", before: "0.00 USD", after: "900.00 USD" }],
});

export const approvalContent = (): Record<string, unknown> => content(approvalComponents(), approvalData());
