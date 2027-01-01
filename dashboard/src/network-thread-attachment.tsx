import { useLayoutEffect, useState } from "react";
import { name } from "./network-thread-transcript";

export const received = (a?: Attachment) => !!a?.revision && typeof a.revision === "object" && "received" in a.revision;
export type Attachment = { scope_id: string; revision: unknown; note_id: string; text: string };

export function reviewedAttachment(
  note: Attachment | undefined, consent: string | undefined, participants: string[][],
  plan?: { routes: { key_id: string }[]; sender_scope: string },
) {
  if (!note || !consent) return note;
  const inboxes = plan ? plan.routes.map(r => ["inbox:" + r.key_id, plan.sender_scope]) : [];
  return { ...note, text: received(note) ? "" : note.text, approved_audience: [...inboxes, ...participants] };
}

export function useProjectBrief(note: Attachment | undefined, audience: string) {
  const [choice, setChoice] = useState("");
  useLayoutEffect(() => setChoice(""), [audience, note]);
  const action = note ? choice || undefined : undefined;
  let detail = "";
  if (action === "save") detail = "Each linked agent keeps up to eight notes for up to seven days. If Cluster membership or encryption keys change, share the note again.";
  if (action === "recall") detail = "Linked agents look up their saved copy. Guard won’t resend the note to them. Local agents receive the note. Replies may quote it.";
  const picker = note && <div className="space-y-1">
    <label className="block">How should linked agents use this note?
      <select className="mt-1 min-h-11 w-full rounded-lg border bg-white px-2" value={choice}
        onChange={e => setChoice(e.target.value)}>
        <option value="">Share for this request</option>
        <option value="save">Keep for up to seven days</option>
        <option value="recall">Use their saved copy</option>
      </select>
    </label>
    {action && <p role="status">{detail} Each agent needs an updated inbox with project notes enabled in How to get replies.</p>}
  </div>;
  return { action, detail, picker };
}

export function NotePreview({ attachment, notes, app, setAttachment }: {
  attachment: Attachment;
  notes: Attachment[];
  app?: string;
  setAttachment: (note?: Attachment) => void;
}) {
  return (
    <>
      <summary className="cursor-pointer break-words font-semibold">
        {!app && "Source disconnected"}{app && (received(attachment) ? "Received note in " : "Note from ") + name(app)}
        <span className="block truncate font-normal group-open:hidden">{attachment.text}</span>
      </summary>
      <blockquote className="whitespace-pre-wrap break-words">{attachment.text}</blockquote>
      {notes.length > 1 && (
        <select
          className="block w-full rounded-lg border p-2"
          aria-label="Change attached note"
          value=""
          onChange={(e) => setAttachment(notes[Number(e.target.value)])}
        >
          <option disabled value="">Choose another note</option>
          {notes.map((note, index) => note !== attachment && (
            <option key={index} value={index}>{received(note) && "Received · "}{note.text.slice(0, 80)}</option>
          ))}
        </select>
      )}
    </>
  );
}
