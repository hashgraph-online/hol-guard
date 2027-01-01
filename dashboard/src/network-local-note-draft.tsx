import type { NetworkSenderSelection } from "./guard-api";
import { deviceProfiles, NetworkAccessError, type DeviceProfilePage } from "./network-enrollment-api";
import { profileLabels } from "./network-choice-labels";
import { useLayoutEffect, useRef, useState } from "react";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { ActionButton } from "./approval-center-primitives";
import { useCopyValue } from "./network-transfer";

export function useSendingProject(initialAsk: boolean, text: string, loading: boolean, choices: ContextWorkspaceScope[]) {
  const [project, setProject] = useState<ContextWorkspaceScope>();
  const initial = useRef(initialAsk ? text : undefined);
  useLayoutEffect(() => {
    // A saved question may arrive already filled in. Never select after an edit.
    if (text !== initial.current) initial.current = undefined;
    if (initial.current === undefined || loading) return;
    initial.current = undefined;
    if (!project && choices.length === 1) setProject(choices[0]);
  }, [loading, choices, project, text]);
  return [project, setProject] as const;
}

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
    <p className="text-sm">Nothing sent. Finish setting up messaging in Context to send this note in the Cluster.</p>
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

export function useNoteSender(setError: (message: string | null) => void) {
  const [sender, setSender] = useState<NetworkSenderSelection>();
  const [profiles, setProfiles] = useState<DeviceProfilePage>();
  const [loadingNames, setLoadingNames] = useState(false);
  const label = profileLabels(profiles?.profiles);
  async function loadNames() {
    setLoadingNames(true);
    setError(null);
    try {
      const page = await deviceProfiles({ action: "list" });
      const local = page.profiles.filter(p => p.thisDevice);
      if (!local.length) setError("Set up a work name on this device in Profiles first.");
      else if (sender) setError("Names refreshed. Choose a work name again or send with your device only.");
      setProfiles({ ...page, profiles: local });
      setSender(undefined);
    } catch (error) {
      setError(error instanceof NetworkAccessError
        ? error.message + " A work name is optional."
        : "Guard couldn’t refresh work names. Check your Cloud connection and try again.");
    } finally {
      setLoadingNames(false);
    }
  }
  return { sender, setSender, profiles, label, loadingNames, loadNames };
}

export function SenderFields({ profiles, sender, setSender, loadingNames, loadNames, label, clearError }:
  ReturnType<typeof useNoteSender> & { clearError: () => void }) {
  const nameAction = profiles ? "Refresh names" : "Include a work name";
  return <div className="flex min-w-0 flex-wrap items-end gap-2 text-sm sm:col-span-2">
    {profiles && profiles.profiles.length > 0 && <label className="grid min-w-0 flex-auto basis-48 gap-1 font-medium">
      Work name
      <select className="min-h-11 min-w-0 rounded-lg border border-slate-300 bg-white px-3"
        value={sender?.profile_id ?? ""} disabled={loadingNames} onChange={event => {
          const choice = profiles.profiles.find(p => p.id === event.target.value);
          setSender(choice && { scope: profiles.scope, profile_id: choice.id, name: choice.name });
          clearError();
        }}>
        <option value="">Device only</option>
        {profiles.profiles.map(p => <option key={p.id} value={p.id}>{label(p)}</option>)}
      </select>
    </label>}
    <ActionButton variant="quiet" disabled={loadingNames} onClick={() => void loadNames()}>
      {loadingNames ? "Checking names…" : nameAction}
    </ActionButton>
    {sender && <p role="status" className="w-full min-w-0 [overflow-wrap:anywhere]">
      {label({ id: sender.profile_id, name: sender.name }) !== sender.name &&
        <span className="block">Selected profile · <bdi>{sender.profile_id}</bdi></span>}
      This message will show <bdi className="font-medium">{sender.name}</bdi> even if you rename the profile later.
      Only share your name with members using an updated alpha.
    </p>}
  </div>;
}
