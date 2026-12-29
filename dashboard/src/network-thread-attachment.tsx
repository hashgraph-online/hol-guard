import { name } from "./network-thread-transcript";

export const received = (a?: Attachment) => !!a?.revision && typeof a.revision === "object" && "received" in a.revision;
export type Attachment = { scope_id: string; revision: unknown; note_id: string; text: string };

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
          onChange={(e) => setAttachment(notes.find((note) => note.note_id === e.target.value))}
        >
          <option disabled value="">Choose another note</option>
          {notes.filter((n) => n.note_id !== attachment.note_id).map((note) => (
            <option key={note.note_id} value={note.note_id}>{received(note) && "Received · "}{note.text.slice(0, 80)}</option>
          ))}
        </select>
      )}
    </>
  );
}
