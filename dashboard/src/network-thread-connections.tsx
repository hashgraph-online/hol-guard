import { useCallback, useState, useEffect, useLayoutEffect } from "react";
import {
  contextAgentAvailability,
  listContextAgentSessions,
  listContextWorkspaces,
  type ContextWorkspaceScope,
} from "./context-assistance/workspaces-api";
import { connectorStatus, type ChatSnapshot } from "./network-cloud-connector";
import { projectSessions, readProjectStatus } from "./network-project-sessions";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { fetchSettings } from "./guard-api";
import { usesChat } from "./network-thread-transcript";

export const cloud = (p: ContextWorkspaceScope | undefined): p is ContextWorkspaceScope =>
  !!p && usesChat(p.app);

export function useConnectorTeam(chats: ContextWorkspaceScope[], next?: ContextWorkspaceScope) {
  // Keep the panel that owns the one-time address mounted across polling refreshes.
  const [pinned, setPinned] = useState<string>();
  const [managing, setManaging] = useState(0);
  const nextChat = chats.find((chat) => chat.scope_id === pinned) ?? next;
  const id = nextChat?.scope_id;
  const onSetup = useCallback((active: boolean) => setPinned(active ? id : undefined), [id]);
  const onManage = useCallback((active: boolean) => setManaging((n) => n + (active ? 1 : -1)), []);
  return { nextChat, onSetup, onManage, connecting: !!pinned || managing > 0 };
}

export function useWaitingBots(
  network: string,
  device: string,
  selected: (ContextWorkspaceScope | undefined)[],
  sessions: Map<string, string>,
) {
  const ordered = selected.filter(cloud);
  // Poll by scope so changing who speaks first preserves each panel and its feedback.
  const bots = [...ordered].sort((a, b) => a.scope_id.localeCompare(b.scope_id));
  const key = JSON.stringify([network, device, ...bots.map((p) => [p.scope_id, sessions.get(p.scope_id)])]);
  const [checkResult, setCheckResult] = useState<{ key: string; states: string[]; next?: number; chats: Map<string, ChatSnapshot> }>();
  useEffect(() => {
    if (!bots.length) {
      setCheckResult(undefined);
      return;
    }
    const controller = new AbortController();
    let timer: number;
    async function check() {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]);
      const observedAt = performance.now();
      const started = Date.now();
      const rows = await listContextAgentSessions(signal).catch(() => null);
      const chats = new Map<string, ChatSnapshot>();
      const active = await Promise.all(
        bots.map(async (p) => {
          if (!rows) return "unknown";
          try {
            const status = await connectorStatus(network, device, p, signal);
            const session = rows.find((s) => s.session_id === status.session_id &&
              s.expires_in_seconds * 1000 > Date.now() - started);
            chats.set(p.scope_id, { status, session, observedAt });
            if (
              status.state !== "open" ||
              !session ||
              session.phase !== "authorized" ||
              session.scope_id !== p.scope_id
            )
              return "disconnected";
            if (status.waiting) return "ready";
            return "idle";
          } catch {
            return "unknown";
          }
        }),
      );
      if (controller.signal.aborted) return;
      setCheckResult((previous) => {
        // A missed poll must not replace a pending approval with a different chat.
        const prior = previous?.key === key ? previous.next : undefined;
        const next = prior !== undefined && ["unknown", "disconnected"].includes(active[prior])
          ? prior : active.findIndex((state) => state === "disconnected");
        return { key, states: active, chats, next: next < 0 ? undefined : next };
      });
      timer = window.setTimeout(check, 2000);
    }
    void check();
    return () => {
      controller.abort();
      setCheckResult(undefined);
      window.clearTimeout(timer);
    };
  }, [network, device, key]);
  const states = checkResult?.key === key ? checkResult.states : [];
  const matching = (state: string) => ordered.filter((p) => states[bots.indexOf(p)] === state);
  const disconnected = matching("disconnected");
  const pending = checkResult?.key === key ? checkResult.next : undefined;
  // Two clusters may use the same folder and app. Only the connector for
  // this cluster can identify the intended session. Never use a folder match.
  const targets = new Map(sessions);
  bots.forEach((p, i) => {
    const id = checkResult?.chats.get(p.scope_id)?.session?.session_id;
    if (id && (states[i] === "ready" || states[i] === "idle")) targets.set(p.scope_id, id);
    else targets.delete(p.scope_id);
  });
  return {
    targets,
    snapshots: checkResult?.key === key ? checkResult.chats : undefined,
    checking: (bots.length > 0 && !states.length),
    missing: matching("idle"),
    disconnected,
    next: pending !== undefined && states[pending] === "unknown" ? bots[pending] : disconnected[0],
    retrying: matching("unknown"),
  };
}

export function useProjects(nativeSetup: boolean, canStart: boolean, enabled: boolean, canStartOmp = false) {
  const [disabled, setDisabled] = useState(false);
  const [failed, setFailed] = useState(false);
  const [revision, reload] = useState(0);
  const [approval, setApproval] = useState<GuardApprovalGatePublicConfig | null>();
  const [open, setOpen] = useState(new Map<string, string>());
  const [occupied, setOccupied] = useState(0);
  const [sessions, setSessions] = useState(new Map<string, string>());
  const [loaded, setLoaded] = useState(false);
  useLayoutEffect(() => { setLoaded(false); }, [enabled]);
  const [projects, setProjects] = useState<ContextWorkspaceScope[]>([]);
  const [allProjects, setAllProjects] = useState<ContextWorkspaceScope[]>([]);
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const { signal } = controller;
    let request = 0;
    let timer: number;
    async function refresh() {
      window.clearTimeout(timer);
      const started = Date.now();
      const current = ++request;
      try {
        const [all, active, settings] = await Promise.all([
          readProjectStatus(listContextWorkspaces, signal),
          readProjectStatus(contextAgentAvailability, signal),
          nativeSetup ? fetchSettings() : undefined,
        ]);
        if (signal.aborted || current !== request) return;
        setDisabled(false);
        setLoaded(true);
        setApproval(settings?.settings.approval_gate ?? null);
        setFailed(false);
        const { ids, next } = projectSessions(active.sessions, started);
        setOpen(new Map(ids));
        setOccupied(active.occupied);
        timer = window.setTimeout(refresh, next);
        for (const project of all) {
          const fresh = (canStart && project.app === "codex") || (canStartOmp && project.app === "omp");
          // An existing terminal session need not be listening for work.
          if (fresh) {
            ids.set(project.scope_id, `start:${project.app}`);
          }
        }
        setSessions(ids);
        setAllProjects(all);
        setProjects(
          all.filter(
            (p) =>
              !p.revoked &&
              p.network_context_admission &&
              p.sharing?.notes.propose &&
              (ids.get(p.scope_id) || (nativeSetup && cloud(p))),
          ),
        );
      } catch (error) {
        if (!signal.aborted && current === request) {
          const off = error instanceof ContextAssistanceApiError && error.code === "native_context_assistance_disabled";
          setDisabled(off);
          if (off) {
            setLoaded(false);
            setAllProjects([]);
            setProjects([]);
          }
          setFailed(!off);
          setApproval(undefined);
          timer = window.setTimeout(refresh, 5000);
        }
      }
    }
    void refresh();
    window.addEventListener("focus", refresh);
    return () => {
      controller.abort();
      window.removeEventListener("focus", refresh);
      window.clearTimeout(timer);
    };
  }, [revision, nativeSetup, canStart, enabled, canStartOmp]);

  return {
    projects,
    disabled,
    loaded: enabled && loaded && !failed,
    failed,
    retry: () => reload((v) => v + 1),
    sessions, open, occupied,
    connection: nativeSetup ? { approval, allProjects, refresh: () => reload((v) => v + 1) } : undefined,
  };
}
