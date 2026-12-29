import { useRef } from "react";
import { ActionButton } from "./approval-center-primitives";
import { useCopyValue } from "./network-transfer";

export function LocalClusterNoteDraft({ text, discard, brokerOnly }: { brokerOnly?: boolean; text: string; discard: () => void }) {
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
    <p className="text-sm">Nothing sent. Finish setting up messaging in Shared context to send this note in the Cluster.</p>
    <textarea ref={noteField} aria-label="Unsent note" className="w-full rounded-lg border p-3" rows={4} value={text} readOnly />
    {!brokerOnly && <p className="text-sm">Read the note before you paste it into a chat. Your agent could follow instructions in it, like editing files it can access.</p>}
    <div className="flex flex-wrap gap-2">
      {!brokerOnly && <ActionButton variant="outline" onClick={copyNote}>Copy note</ActionButton>}
      <ActionButton variant="quiet" onClick={discard}>Discard draft</ActionButton>
    </div>
    <p role="status" className="text-sm empty:sr-only">{status}</p>
    <p className="text-sm">Leaving this screen closes the draft.</p>
  </div>;
}
