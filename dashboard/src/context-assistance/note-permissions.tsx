import type { ContextNotesAccess } from "./workspaces-api";

export function NotePermissions({ value, disabled, change }: {
  value: ContextNotesAccess; disabled: boolean; change: (next: ContextNotesAccess) => void;
}) {
  return <div className="space-y-0.5 rounded-xl bg-surface-1/70 px-3 py-1.5 text-sm text-brand-dark/80">
    <label className="flex min-h-11 cursor-pointer items-center gap-3"><input type="checkbox" className="size-4 accent-brand-blue" checked={value.read} disabled={disabled}
      onChange={event => change({ read: event.target.checked, propose: event.target.checked && value.propose })} />Let it read shared notes you approved</label>
    <label className="flex min-h-11 cursor-pointer items-center gap-3"><input type="checkbox" className="size-4 accent-brand-blue" checked={value.propose} disabled={disabled || !value.read}
      onChange={event => change({ read: value.read, propose: event.target.checked })} />Let it suggest new notes for you to review</label>
  </div>;
}
