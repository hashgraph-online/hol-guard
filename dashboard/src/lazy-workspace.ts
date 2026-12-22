import { lazy, type FunctionComponent, type LazyExoticComponent } from "react";

export const CHUNK_RELOAD_STORAGE_KEY = "hol-guard-dashboard-chunk-reload";
export const CHUNK_RELOAD_DELAY_MS = 400;

export type WorkspaceModuleLoader<T> = () => Promise<T>;

export type LoadWorkspaceModuleOptions = {
  delayMs?: number;
  moduleId?: string;
  reload?: () => void;
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  wait?: (ms: number) => Promise<void>;
};

// A tab opened before Guard restarted on a new version still runs the old entry
// bundle. Its next lazy chunk comes from the new build and fails to link against
// the old shared modules, so treat those link errors as stale chunks too.
const MODULE_LINK_ERROR_PATTERNS = [
  /does not provide an export named/, // Chromium
  /importing binding name .* is not found/, // WebKit
  /import not found:/, // Gecko
  /ambiguous indirect export:/, // Gecko
];

export function isChunkLoadError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  const normalized = message.toLowerCase();
  return (
    normalized.includes("failed to fetch dynamically imported module") ||
    normalized.includes("error loading dynamically imported module") ||
    normalized.includes("importing a module script failed") ||
    normalized.includes("loading chunk") ||
    MODULE_LINK_ERROR_PATTERNS.some((pattern) => pattern.test(normalized))
  );
}

function defaultWait(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

// Ask screens before an automatic reload, without opening a native dialog.
export function hasUnsavedWork(): boolean {
  return typeof window !== "undefined" && typeof window.dispatchEvent === "function" &&
    !window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
}

function reloadDocument(reload: (() => void) | undefined): boolean {
  if (reload) {
    reload();
    return true;
  }
  if (typeof window !== "undefined") {
    window.location.reload();
    return true;
  }
  return false;
}

function storageGet(storage: Pick<Storage, "getItem">, key: string): string | null {
  try {
    return storage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(storage: Pick<Storage, "setItem">, key: string, value: string): boolean {
  try {
    storage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

export function browserSessionStorage(): Pick<Storage, "getItem" | "setItem" | "removeItem"> | undefined {
  try {
    if (typeof sessionStorage === "undefined") {
      return undefined;
    }
    return sessionStorage;
  } catch {
    return undefined;
  }
}

export async function loadWorkspaceModule<T>(
  loader: WorkspaceModuleLoader<T>,
  options: LoadWorkspaceModuleOptions = {},
  draftFallback?: () => T,
): Promise<T> {
  try {
    return await loader();
  } catch (error) {
    if (!isChunkLoadError(error)) {
      throw error;
    }
    const storage = options.storage;
    const failureMessage = error instanceof Error ? error.message : String(error);
    const failureFingerprint = `${options.moduleId ?? "anonymous-workspace-module"}:${failureMessage}`;
    if (!storage || storageGet(storage, CHUNK_RELOAD_STORAGE_KEY) === failureFingerprint) {
      throw error;
    }
    // Scope the marker to this exact stale chunk failure. The same document and
    // chunk set cannot loop, while a later deployment with a different failed
    // chunk retains its one recovery attempt in the same tab.
    if (!storageSet(storage, CHUNK_RELOAD_STORAGE_KEY, failureFingerprint)) {
      throw error;
    }
    const wait = options.wait ?? defaultWait;
    await wait(options.delayMs ?? CHUNK_RELOAD_DELAY_MS);
    if (draftFallback && hasUnsavedWork()) {
      // React.lazy must settle even when the current form needs to stay open.
      try { storage.removeItem(CHUNK_RELOAD_STORAGE_KEY); } catch { /* storage became unavailable */ }
      return draftFallback();
    }
    if (!reloadDocument(options.reload)) {
      throw error;
    }
    return new Promise<T>(() => {
      // The document unloads on reload; keep React.lazy pending until then.
    });
  }
}

export function lazyWorkspace<T extends FunctionComponent<never>>(
  moduleId: string,
  loader: WorkspaceModuleLoader<{ default: T }>,
  draftFallback?: FunctionComponent<Parameters<T>[0]>,
): LazyExoticComponent<FunctionComponent<Parameters<T>[0]>> {
  const load = async (): Promise<{ default: FunctionComponent<Parameters<T>[0]> }> => {
    const module = await loadWorkspaceModule<{ default: FunctionComponent<Parameters<T>[0]> }>(
      loader, { moduleId, storage: browserSessionStorage() }, draftFallback && (() => ({ default: draftFallback })),
    );
    return { default: module.default };
  };
  return lazy(load);
}
