import { useRef } from "react";
import { ActionButton } from "./approval-center-primitives";
import { useCopyValue } from "./network-transfer";

export function LocalClusterNoteDraft({ text, discard }: { text: string; discard: () => void }) {
  const noteField = useRef<HTMLTextAreaElement>(null);
  const { copy, status } = useCopyValue(text,
    "Note copied. Paste it into the chat you choose.",
    "Clipboard access is unavailable. The note is selected so you can copy it yourself.");

  async function copyNote() {
    if (await copy() !== false) return;
    noteField.current?.focus();
    noteField.current?.select();
  }

  return <div className="space-y-2">
    <p className="text-sm">No recipient is ready to receive this note in the Cluster. To send it here, finish the messaging steps in Shared context.</p>
    <p className="text-sm">You can also copy the note into a chat you choose. This draft stays open until you leave the screen.</p>
    <div className="flex flex-wrap gap-2">
      <ActionButton variant="outline" onClick={copyNote}>Copy note</ActionButton>
      <ActionButton variant="quiet" onClick={discard}>Discard draft</ActionButton>
    </div>
    <p role="status" className="text-sm empty:sr-only">{status}</p>
    <textarea ref={noteField} aria-label="Unsent note" className="w-full rounded-lg border p-3" rows={4} value={text} readOnly />
  </div>;
}
