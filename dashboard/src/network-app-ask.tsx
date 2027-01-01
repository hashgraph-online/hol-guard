import { useEffect, useState } from "react";
import { HiMiniCheck, HiOutlineClipboard } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import { BrandHero } from "./brand-hero";
import { requestContextWorkspace } from "./context-assistance/workspaces-api";
import { appList } from "./network-connect-apps";
import { focusNetworkName } from "./network-start";

const ideas = ["should I lease or buy a car?", "plan a week of easy dinners for two", "how do I ask for a refund politely?"];
const quiet = "min-h-11 font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue";

type AppAsk = { state: "on" | "off" | "another_cluster"; apps?: string[] };

/** Whether your apps can ask this Cluster, and the way to stop them. */
export function useAppAsk(network: string, device: string) {
  const [asks, setAsks] = useState<AppAsk>();
  const [failed, setFailed] = useState(false);
  const [checked, setChecked] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    setAsks(undefined);
    setChecked(false);
    // Older runtimes don’t know this question. The page works as before without it.
    void requestContextWorkspace("workspace", { action: "cluster_ask", network_id: network, device_ref: device }, undefined, controller.signal)
      .then(result => { if (!controller.signal.aborted) setAsks(result as AppAsk); }).catch(() => {})
      .finally(() => { if (!controller.signal.aborted) setChecked(true); });
    return () => controller.abort();
  }, [network, device]);
  async function stop() {
    setFailed(false);
    try {
      await requestContextWorkspace("workspace-access", { action: "stop_cluster_ask", network_id: network });
      setAsks({ state: "off" });
    } catch { setFailed(true); }
  }
  return { asks, checked, failed, stop };
}

function Phrase({ text }: { text: string }) {
  const [copied, setCopied] = useState<boolean>();
  useEffect(() => setCopied(undefined), [text]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch { setCopied(false); }
  }
  return <div className="max-w-2xl space-y-2">
    <div className="flex flex-wrap items-center gap-3 rounded-lg bg-white p-3 pl-4 text-brand-dark">
      <p className="min-w-0 flex-1 basis-56 select-all text-lg leading-7 [overflow-wrap:anywhere]">{text}</p>
      <button type="button" onClick={() => void copy()} className="inline-flex min-h-11 items-center gap-2 rounded-lg px-3 text-sm font-semibold text-blue-700 hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-brand-blue">
        {copied ? <HiMiniCheck className="size-5" aria-hidden="true" /> : <HiOutlineClipboard className="size-5" aria-hidden="true" />}{copied ? "Copied" : "Copy"}
      </button>
    </div>
    <p role="status" className={copied === false ? "text-sm" : "sr-only"}>{copied === true && "Copied"}{copied === false && "Select the text above and copy it."}</p>
  </div>;
}

function Stop({ stop, failed, className }: { stop: () => Promise<void>; failed: boolean; className: string }) {
  const [busy, setBusy] = useState(false);
  return <>
    <button type="button" disabled={busy} className={className} onClick={() => { setBusy(true); void stop().finally(() => setBusy(false)); }}>{busy ? "Turning off…" : "Stop apps from asking"}</button>
    {failed && <p role="alert">Guard couldn’t turn this off. Try again.</p>}
  </>;
}

/** The first thing to do after connecting: go back to your own app and ask. */
function FirstAsk({ apps, answering, stop, failed, tryHere }: {
  apps: string[]; answering: string[]; stop: () => Promise<void>; failed: boolean; tryHere?: () => void;
}) {
  const [idea, setIdea] = useState(0);
  const light = "min-h-11 font-medium text-white underline focus-visible:outline-2 focus-visible:outline-white";
  return <BrandHero tone="clear" liveLabel="Listening for your first question" compact markOnSmall="inline" labelledBy="first-ask">
    <h2 id="first-ask" ref={focusNetworkName} tabIndex={-1} className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0">You’re connected. Now go ask something.</h2>
    <p className="max-w-xl text-base leading-7 text-white/85">Open a new conversation in {appList(apps, "disjunction")} and say:</p>
    <Phrase text={"Ask my Cluster: " + ideas[idea]} />
    <p className="max-w-xl text-sm leading-6 text-white/80">{appList(answering)} will answer, and your app shows you the result. You can watch it happen here. If the app was already open, restart it first. It may ask you to allow this once.</p>
    <div className="flex flex-wrap gap-x-6 text-sm">
      <button type="button" onClick={() => setIdea((idea + 1) % ideas.length)} className={light}>Show another example</button>
      {tryHere && <button type="button" onClick={tryHere} className={light}>Try it here first</button>}
      <Stop stop={stop} failed={failed} className={light} />
    </div>
  </BrandHero>;
}

export function AppAskPanel({ asks, failed, stop, apps, started, connect, tryHere }: Omit<ReturnType<typeof useAppAsk>, "checked"> & {
  apps: string[];
  /** Something was already asked here. */
  started: boolean;
  connect?: () => void;
  /** Opens Guard’s own question box. */
  tryHere?: () => void;
}) {
  if (!asks) return null;
  if (asks.state === "on") {
    const answering = asks.apps ?? [];
    if (!started) return <FirstAsk {...{ apps, answering, stop, failed, tryHere }} />;
    return <section aria-label="Ask from your apps" className="flex flex-wrap items-center gap-x-6 gap-y-1 border-y border-brand-dark/10 py-3 text-sm text-slate-600">
      <p className="min-w-0 flex-1 basis-72"><span className="font-semibold text-brand-dark">Your apps can ask here.</span> In {appList(apps, "disjunction")}, say “Ask my Cluster” and your question.</p>
      <Stop stop={stop} failed={failed} className={quiet} />
    </section>;
  }
  if (!connect) return null;
  const elsewhere = asks.state === "another_cluster";
  return <section aria-label="Ask from your apps" className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-lg bg-[#eef0ff] px-4 py-3 text-brand-dark">
    <div className="min-w-0 flex-1 basis-72 text-sm leading-6">
      <h3 className="text-base font-semibold">{elsewhere ? "Your apps ask another Cluster" : "Ask from the apps you already use"}</h3>
      <p>{elsewhere ? "They can use one Cluster at a time. Switch them here if you’d rather use this one." : "Say “Ask my Cluster” in any of them, and the answers come back to you there."}</p>
    </div>
    <ActionButton onClick={connect}>{elsewhere ? "Use this Cluster" : "Connect my apps"}</ActionButton>
  </section>;
}
