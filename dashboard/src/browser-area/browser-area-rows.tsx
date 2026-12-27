import type { ComponentType, ReactNode } from "react";

import type { BrowserAreaDensity } from "./browser-area-model";

type IconComponent = ComponentType<{ className?: string; "aria-hidden"?: boolean | "true" | "false" }>;
export type TileTone = "brand" | "safe" | "attention" | "neutral";

const TILE_TONE: Record<TileTone, string> = {
  brand: "bg-brand-blue/10 text-brand-blue",
  safe: "bg-brand-green-bg text-brand-green-text",
  attention: "bg-brand-attention-bg text-brand-attention-text",
  neutral: "bg-slate-100 text-brand-dark/70",
};

/** The quiet square an icon sits in. Colour marks the kind of thing, never a risk ranking. */
export function IconTile(props: { icon: IconComponent; tone?: TileTone; small?: boolean }) {
  const Icon = props.icon;
  const size = props.small ? "size-8" : "size-10";
  return (
    <span aria-hidden="true" className={`grid ${size} shrink-0 place-items-center rounded-lg ${TILE_TONE[props.tone ?? "brand"]}`}>
      <Icon className={props.small ? "size-4" : "size-5"} aria-hidden="true" />
    </span>
  );
}

/** Secondary action: white, hairline border, 44px target. Same shape as every other secondary button. */
export const ACTION =
  "inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-4 text-sm font-semibold text-brand-dark transition-colors hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 disabled:cursor-not-allowed disabled:opacity-60";

/** A page section: its own icon, one heading, one line of purpose, then ruled rows. */
export function Section(props: { id: string; icon: IconComponent; title: string; summary: string; count?: number; children: ReactNode }) {
  return (
    <section aria-labelledby={props.id} className="border-t border-brand-dark/10 pt-8">
      <div className="flex items-start gap-3">
        <IconTile icon={props.icon} />
        <div className="min-w-0">
          <h2 id={props.id} className="flex items-center gap-2 text-lg font-semibold tracking-tight text-brand-dark">
            {props.title}
            {props.count === undefined ? null : (
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-semibold tabular-nums text-brand-dark/70">{props.count}</span>
            )}
          </h2>
          <p className="mt-0.5 max-w-[68ch] text-sm text-brand-dark/70">{props.summary}</p>
        </div>
      </div>
      <div className="mt-5">{props.children}</div>
    </section>
  );
}

/** A named group inside a section, such as Allowed or Blocked sites. */
export function Group(props: { icon: IconComponent; tone: TileTone; title: string; count: number; children: ReactNode }) {
  return (
    <div className="mt-6 first:mt-0">
      <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-brand-dark">
        <IconTile icon={props.icon} tone={props.tone} small />
        {props.title}
        <span className="text-xs font-medium tabular-nums text-brand-dark/60">{props.count}</span>
      </h3>
      {props.children}
    </div>
  );
}

export function Empty(props: { icon: IconComponent; children: ReactNode }) {
  const Icon = props.icon;
  return (
    <p className="flex items-center gap-2 border-t border-brand-dark/10 py-4 text-sm text-brand-dark/70">
      <Icon className="size-4 shrink-0 text-brand-dark/60" aria-hidden="true" />
      {props.children}
    </p>
  );
}

/** Ruled rows: a hairline over the list and under every row, never a box per item. */
export function RowList(props: { children: ReactNode }) {
  return <ul className="border-t border-brand-dark/10">{props.children}</ul>;
}

export function Row(props: { icon: IconComponent; tone?: TileTone; children: ReactNode; action?: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-brand-dark/10 py-4">
      <IconTile icon={props.icon} tone={props.tone ?? "neutral"} small />
      <div className="min-w-0 flex-1 basis-56">{props.children}</div>
      {props.action}
    </li>
  );
}

/** A site, origin or other exact identifier. Mono keeps it exact; it wraps so a phone never scrolls sideways. */
export function Identifier(props: { children: ReactNode }) {
  return <p className="break-all font-mono text-sm font-medium text-brand-dark">{props.children}</p>;
}

/** Advanced and Developer details, one per line, wrapped so long digests never widen the page. */
export function Details(props: { density: BrowserAreaDensity; advanced: Array<[string, string]>; developer: Array<[string, string]> }) {
  const lines = props.density === "simple" ? [] : [...props.advanced, ...(props.density === "developer" ? props.developer : [])];
  if (lines.length === 0) return null;
  return (
    <dl className="mt-2 grid grid-cols-1 gap-x-4 gap-y-1 text-xs text-brand-dark/70 sm:grid-cols-[max-content_1fr]">
      {lines.map(([term, value]) => (
        <div key={term} className="contents">
          <dt className="font-medium">{term}</dt>
          <dd className="break-all font-mono">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
