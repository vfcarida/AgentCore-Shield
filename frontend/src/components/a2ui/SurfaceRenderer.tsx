"use client";

/**
 * Renders a parsed A2UI 1.0 surface with the Playground catalog only.
 *
 * Input is a `ParsedSurface` from `parseSurfaceContent`, so unknown components, raw HTML, and
 * deprecated theme keys never get here. Every string is rendered as React text. Bound values
 * come from the surface's server-side data model, never from the model's text.
 */

import type { ReactNode } from "react";

import type { AllowedAction } from "@/lib/a2ui/catalog";
import type { Binding, DiffRow, ParsedComponent, ParsedSurface, Value } from "@/lib/a2ui/parser";

export interface SurfaceRendererProps {
  surface: ParsedSurface;
  onAction?: (action: AllowedAction, surfaceId: string) => void;
  disabled?: boolean;
}

const TONES: Record<string, string> = {
  neutral: "bg-slate-700 text-slate-100",
  info: "bg-sky-800 text-sky-100",
  success: "bg-emerald-800 text-emerald-100",
  warning: "bg-amber-700 text-amber-50",
  danger: "bg-rose-800 text-rose-50",
};

const TEXT: Record<string, string> = {
  body: "text-sm text-slate-100",
  caption: "text-xs text-slate-400",
  heading: "text-base font-semibold text-white",
  mono: "font-mono text-xs text-slate-200",
};

const BUTTONS: Record<string, string> = {
  primary: "bg-shield-blue hover:bg-blue-500 text-white",
  danger: "bg-rose-700 hover:bg-rose-600 text-white",
  neutral: "bg-slate-700 hover:bg-slate-600 text-white",
};

function resolve(value: string | Binding | undefined, data: Readonly<Record<string, Value>>): Value | undefined {
  if (value === undefined || typeof value === "string") return value;
  return data[value.path];
}

function DiffTable({ rows }: { rows: readonly DiffRow[] }) {
  return (
    <table className="w-full border-collapse text-left font-mono text-xs" data-testid="a2ui-difftable">
      <thead>
        <tr className="text-slate-400">
          <th className="py-1 pr-2 font-normal">Field</th>
          <th className="py-1 pr-2 font-normal">Before</th>
          <th className="py-1 font-normal">After</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.field} className="border-t border-slate-700">
            <td className="py-1 pr-2 text-slate-300">{row.field}</td>
            <td className="py-1 pr-2 text-rose-300 line-through decoration-rose-500/60">{row.before}</td>
            <td className="py-1 text-emerald-300">{row.after}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Node({ node, surface, onAction, disabled }: { node: ParsedComponent; surface: ParsedSurface; onAction?: SurfaceRendererProps["onAction"]; disabled?: boolean }): ReactNode {
  const data = surface.dataModel;
  const kids = node.children.map((child) => <Node key={child.id} node={child} surface={surface} onAction={onAction} disabled={disabled} />);
  const text = (prop: string) => {
    const v = resolve(node.props[prop], data);
    return typeof v === "string" ? v : "";
  };
  switch (node.type) {
    case "Card":
      return (
        <section className="rounded-md border border-slate-600 bg-navy-900 p-3" data-testid="a2ui-card">
          {text("title") && <h3 className="mb-2 text-sm font-semibold text-white">{text("title")}</h3>}
          <div className="flex flex-col gap-2">{kids}</div>
        </section>
      );
    case "Row":
      return <div className="flex flex-wrap items-center gap-2">{kids}</div>;
    case "Text":
      return <p className={TEXT[(node.props.variant as string) ?? "body"] ?? TEXT.body}>{text("text")}</p>;
    case "Badge":
      return <span className={`rounded px-2 py-0.5 text-xs font-medium ${TONES[(node.props.tone as string) ?? "neutral"] ?? TONES.neutral}`}>{text("label")}</span>;
    case "DiffTable": {
      const rows = resolve(node.props.rows, data);
      return Array.isArray(rows) ? <DiffTable rows={rows} /> : null;
    }
    case "Button":
      return (
        <button
          type="button"
          disabled={disabled || !onAction}
          onClick={() => node.action && onAction?.(node.action, surface.surfaceId)}
          className={`rounded px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40 ${BUTTONS[(node.props.style as string) ?? "neutral"] ?? BUTTONS.neutral}`}
          data-action={node.action}
        >
          {text("label")}
        </button>
      );
    default:
      return null;
  }
}

export function SurfaceRenderer({ surface, onAction, disabled }: SurfaceRendererProps) {
  if (!surface.root) return null;
  return <Node node={surface.root} surface={surface} onAction={onAction} disabled={disabled} />;
}
