import { useEffect, useState } from "react";
import { RECENT_PROJECTS_KEY, readRecentProjects, rememberProject, type RecentProject } from "./context-assistance/recent-projects";

export function useRecentFolder(app: string, team: boolean, path: string) {
  const sending = app === "dashboard";
  const [recent, setRecent] = useState(() => sending ? [] : readRecentProjects());
  const [remember, setRemember] = useState(false);
  useEffect(() => {
    if (sending) return;
    const refresh = () => setRecent(readRecentProjects());
    const changed = (e: StorageEvent) => {
      if (!e.key || e.key === RECENT_PROJECTS_KEY) refresh();
    };
    window.addEventListener("storage", changed);
    window.addEventListener(RECENT_PROJECTS_KEY, refresh);
    return () => {
      window.removeEventListener("storage", changed);
      window.removeEventListener(RECENT_PROJECTS_KEY, refresh);
    };
  }, [sending]);
  const matches = (item: RecentProject) => team ? item.team : item.app === app && !item.files.length;
  const canSave = !sending && !recent.some(item => item.workspace === path && (!team || item.team));
  function rememberFolder() {
    if (!canSave || !remember) return;
    if (!team && readRecentProjects().some(item => item.workspace === path)) return;
    rememberProject({ workspace: path, app: team ? "cluster-team" : app, files: [], ...(team && { team: true }) });
  }
  return { shortcut: recent.find(matches)?.workspace, canSave, remember, setRemember, rememberFolder };
}
