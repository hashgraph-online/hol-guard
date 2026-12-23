import { ActionButton } from "./approval-center-primitives";
import { useCopyValue } from "./network-transfer";

export function LocalClusterNoteDraft({ text, discard }: { text: string; discard: () => void }) {
  const { copy, status } = useCopyValue(text,
    "Note copied. Paste it into the chat you choose.",
    "Clipboard access is unavailable. Select and copy the note below.");

  return <div className="space-y-2">
    <p className="text-sm">To use this note in an AI chat, copy it and paste it into the chat yourself. Guard keeps this draft open until you leave the screen.</p>
    <textarea aria-label="Unsent note" className="w-full rounded-lg border p-3" rows={4} value={text} readOnly />
    <div className="flex flex-wrap gap-2">
      <ActionButton variant="outline" onClick={copy}>Copy note</ActionButton>
      <ActionButton variant="quiet" onClick={discard}>Discard draft</ActionButton>
    </div>
    <p role="status" className="text-sm empty:sr-only">{status}</p>
  </div>;
}
