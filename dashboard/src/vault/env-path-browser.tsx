import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniArrowRight,
  HiMiniArrowUp,
  HiMiniDocumentText,
  HiMiniExclamationTriangle,
  HiMiniFolder,
  HiMiniFolderOpen,
  HiMiniHome,
  HiMiniMagnifyingGlass,
} from "react-icons/hi2";
import { Badge } from "../approval-center-primitives";
import { browseVaultEnvDir, pickVaultNativePath, VaultApiError } from "./api";
import type { VaultBrowseEnvFile, VaultBrowseResponse } from "./types";

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

type EnvPathBrowserProps = {
  busy: boolean;
  conflictCandidates: ReadonlyArray<VaultBrowseEnvFile>;
  onPreviewPath: (path: string) => void;
};

export function EnvPathBrowser({
  busy,
  conflictCandidates,
  onPreviewPath,
}: EnvPathBrowserProps) {
  const [pathInput, setPathInput] = useState("");
  const [listing, setListing] = useState<VaultBrowseResponse | null>(null);
  const [loadingDir, setLoadingDir] = useState(false);
  const [pickingMode, setPickingMode] = useState<"file" | "folder" | null>(
    null,
  );
  const [browseError, setBrowseError] = useState<string | null>(null);
  const [dirFilter, setDirFilter] = useState("");
  const requestIdRef = useRef(0);
  const mountedRef = useRef(true);
  const onPreviewPathRef = useRef(onPreviewPath);
  onPreviewPathRef.current = onPreviewPath;

  const loadDirectory = useCallback(async (targetPath: string, query = "") => {
    const requestId = requestIdRef.current + 1;
    requestIdRef.current = requestId;
    setLoadingDir(true);
    setBrowseError(null);
    if (!query) setDirFilter("");
    try {
      const response = await browseVaultEnvDir(targetPath, query);
      if (!mountedRef.current || requestIdRef.current !== requestId) return;
      setListing(response);
      if (!query) setPathInput(response.current_path);
    } catch (error) {
      if (!mountedRef.current || requestIdRef.current !== requestId) return;
      if (
        error instanceof VaultApiError &&
        error.code === "env_path_not_a_directory"
      ) {
        onPreviewPathRef.current(targetPath);
        return;
      }
      setBrowseError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not browse that folder. Check that the local daemon is running.",
      );
    } finally {
      if (mountedRef.current && requestIdRef.current === requestId) {
        setLoadingDir(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void loadDirectory("");
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, [loadDirectory]);

  const handleNativePick = async (mode: "file" | "folder") => {
    if (busy || pickingMode !== null) return;
    setBrowseError(null);
    setPickingMode(mode);
    try {
      const picked = await pickVaultNativePath(
        mode,
        listing?.current_path || pathInput.trim(),
      );
      if (!mountedRef.current || picked.cancelled) return;
      if (mode === "file") {
        requestIdRef.current += 1;
        setLoadingDir(false);
        setPathInput(picked.path);
        onPreviewPathRef.current(picked.path);
        return;
      }
      setPathInput(picked.path);
      await loadDirectory(picked.path);
    } catch (error) {
      if (!mountedRef.current) return;
      setBrowseError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not open the system file selector. Use the folder browser or path box below.",
      );
    } finally {
      if (mountedRef.current) {
        setPickingMode(null);
      }
    }
  };

  const handlePathSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const trimmed = pathInput.trim();
    if (!trimmed || busy || pickingMode !== null) return;
    const base = trimmed.split(/[\\/]/).filter(Boolean).pop() ?? "";
    if (base === ".env" || base.startsWith(".env.")) {
      requestIdRef.current += 1;
      setLoadingDir(false);
      onPreviewPathRef.current(trimmed);
      return;
    }
    void loadDirectory(trimmed);
  };

  const filteredDirectories = useMemo(() => {
    const dirs = listing?.directories ?? [];
    const needle = dirFilter.trim().toLowerCase();
    if (!needle) return dirs;
    return dirs.filter((dir) => dir.name.toLowerCase().includes(needle));
  }, [dirFilter, listing]);

  const envFiles = listing?.env_files ?? [];
  const canGoUp = Boolean(
    listing?.parent_path && listing.parent_path !== listing.current_path,
  );
  const atHome = Boolean(
    listing?.home_path && listing.current_path === listing.home_path,
  );
  const controlsDisabled = busy || pickingMode !== null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={controlsDisabled}
          onClick={() => void handleNativePick("file")}
          className="inline-flex min-h-11 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45"
        >
          <HiMiniDocumentText className="h-4 w-4 shrink-0" aria-hidden="true" />
          {pickingMode === "file"
            ? "Waiting for system selector…"
            : "Choose .env file…"}
        </button>
        <button
          type="button"
          disabled={controlsDisabled}
          onClick={() => void handleNativePick("folder")}
          className="inline-flex min-h-11 items-center gap-2 whitespace-nowrap rounded-lg border border-brand-dark/15 bg-white px-4 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-45"
        >
          <HiMiniFolderOpen
            className="h-4 w-4 shrink-0 text-brand-blue"
            aria-hidden="true"
          />
          {pickingMode === "folder"
            ? "Waiting for system selector…"
            : "Choose folder…"}
        </button>
      </div>

      <form
        onSubmit={handlePathSubmit}
        className="flex flex-col gap-2 sm:flex-row"
      >
        <label className="min-w-0 flex-1">
          <span className="sr-only">Project folder or .env file path</span>
          <input
            value={pathInput}
            onChange={(event) => {
              if (loadingDir) {
                requestIdRef.current += 1;
                setLoadingDir(false);
              }
              setPathInput(event.target.value);
            }}
            placeholder="~/Projects/my-app or /path/to/.env"
            spellCheck={false}
            autoComplete="off"
            disabled={controlsDisabled}
            className="min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white px-3 font-mono text-xs text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25 disabled:opacity-50"
          />
        </label>
        <button
          type="submit"
          disabled={controlsDisabled || !pathInput.trim()}
          className="inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 rounded-lg border border-brand-dark/15 bg-surface-1 px-4 text-sm font-semibold text-brand-dark hover:bg-surface-2 disabled:opacity-45"
        >
          {busy ? "Reading…" : "Go"}
        </button>
      </form>

      {browseError ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-xs leading-5 text-amber-950"
        >
          <HiMiniExclamationTriangle
            className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
            aria-hidden="true"
          />
          <p>{browseError}</p>
        </div>
      ) : null}

      {conflictCandidates.length > 0 ? (
        <div className="rounded-xl border border-brand-blue/35 bg-brand-blue/[0.04] p-3.5">
          <p className="text-xs font-semibold text-brand-dark">
            Choose which .env file to import:
          </p>
          <ul className="mt-2 divide-y divide-brand-dark/10">
            {conflictCandidates.map((file) => (
              <li key={file.path}>
                <button
                  type="button"
                  disabled={controlsDisabled}
                  onClick={() => onPreviewPath(file.path)}
                  className="flex min-h-10 w-full items-center justify-between gap-2 py-2 text-left text-xs hover:text-brand-blue disabled:opacity-50"
                >
                  <span className="inline-flex min-w-0 items-center gap-2 font-mono font-semibold text-brand-dark">
                    <HiMiniDocumentText
                      className="h-4 w-4 shrink-0 text-brand-blue"
                      aria-hidden="true"
                    />
                    <span className="truncate">{file.name}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[11px] text-brand-dark/55">
                    {formatFileSize(file.byte_len)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="overflow-hidden rounded-xl border border-brand-dark/15 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-brand-dark/10 bg-surface-1/70 px-3 py-2">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={controlsDisabled || loadingDir || !listing?.home_path || atHome}
              onClick={() =>
                listing?.home_path && void loadDirectory(listing.home_path)
              }
              className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40"
              aria-label="Go to home folder"
            >
              <HiMiniHome className="h-3.5 w-3.5" aria-hidden="true" />
              Home
            </button>
            <button
              type="button"
              disabled={controlsDisabled || loadingDir || !canGoUp}
              onClick={() =>
                listing?.parent_path && void loadDirectory(listing.parent_path)
              }
              className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40"
              aria-label="Go up one folder"
            >
              <HiMiniArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
              Up
            </button>
          </div>
          {(listing?.directories.length ?? 0) > 8 ||
          listing?.directories_truncated ||
          dirFilter.length > 0 ? (
            <label className="relative min-w-0 flex-1 sm:max-w-[200px]">
              <HiMiniMagnifyingGlass
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-brand-dark/45"
                aria-hidden="true"
              />
              <span className="sr-only">Filter folders</span>
              <input
                value={dirFilter}
                disabled={controlsDisabled}
                onChange={(event) => {
                  const next = event.target.value;
                  setDirFilter(next);
                  if (
                    listing?.current_path &&
                    (listing.directories_truncated ||
                      (listing.total_directories ?? 0) > 200)
                  ) {
                    void loadDirectory(listing.current_path, next);
                  }
                }}
                placeholder="Filter folders"
                className="min-h-9 w-full rounded-lg border border-brand-dark/15 bg-white pl-8 pr-2.5 text-xs text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue"
              />
            </label>
          ) : (
            <span className="text-[11px] font-medium text-brand-dark/60">
              Hidden .env files always shown · never scans node_modules
            </span>
          )}
        </div>

        {listing?.directories_truncated ? (
          <div className="border-b border-brand-dark/10 bg-amber-50/70 px-3.5 py-2 text-[11px] text-amber-950">
            Showing the first {listing.directories.length} of{" "}
            {listing.total_directories ?? listing.directories.length} folders —
            type in <strong className="font-semibold">Filter folders</strong> or
            use <strong className="font-semibold">Choose folder…</strong> above.
          </div>
        ) : null}

        {loadingDir && !listing ? (
          <p className="px-4 py-8 text-center text-xs text-brand-dark/60">
            Loading folders from local daemon…
          </p>
        ) : (
          <div className="max-h-60 divide-y divide-brand-dark/10 overflow-y-auto">
            {envFiles.length > 0 ? (
              <div className="bg-brand-blue/[0.04] px-3 py-2">
                <p className="mb-1.5 text-[11px] font-semibold text-brand-blue">
                  .env files in this folder
                </p>
                <div className="space-y-1.5">
                  {envFiles.map((file) => (
                    <button
                      key={file.path}
                      type="button"
                      disabled={controlsDisabled}
                      onClick={() => onPreviewPath(file.path)}
                      className="flex min-h-11 w-full items-center justify-between gap-3 rounded-lg border border-brand-blue/30 bg-white px-3 py-2 text-left hover:border-brand-blue hover:bg-brand-blue/[0.04] focus:outline-none focus:ring-2 focus:ring-brand-blue/30 disabled:opacity-50"
                    >
                      <span className="inline-flex min-w-0 items-center gap-2">
                        <HiMiniDocumentText
                          className="h-4 w-4 shrink-0 text-brand-blue"
                          aria-hidden="true"
                        />
                        <span className="truncate font-mono text-xs font-semibold text-brand-dark">
                          {file.name}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-brand-dark/55">
                          {formatFileSize(file.byte_len)}
                        </span>
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-brand-blue">
                        Preview keys
                        <HiMiniArrowRight
                          className="h-3.5 w-3.5"
                          aria-hidden="true"
                        />
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            ) : null}

            {filteredDirectories.length > 0 ? (
              filteredDirectories.map((dir) => (
                <button
                  key={dir.path}
                  type="button"
                  disabled={controlsDisabled || loadingDir}
                  onClick={() => void loadDirectory(dir.path)}
                  className="flex min-h-10 w-full items-center justify-between gap-2 px-3.5 py-2 text-left text-xs text-brand-dark hover:bg-surface-1 disabled:opacity-50"
                >
                  <span className="inline-flex min-w-0 items-center gap-2.5">
                    <HiMiniFolder
                      className={`h-4 w-4 shrink-0 ${
                        dir.has_env ? "text-brand-blue" : "text-brand-dark/45"
                      }`}
                      aria-hidden="true"
                    />
                    <span className="truncate font-medium">{dir.name}</span>
                  </span>
                  {dir.has_env ? <Badge tone="success">has .env</Badge> : null}
                </button>
              ))
            ) : envFiles.length === 0 ? (
              <p className="px-4 py-6 text-center text-xs text-brand-dark/60">
                {dirFilter
                  ? `No folders match “${dirFilter}”.`
                  : "No .env files or subfolders here."}
              </p>
            ) : null}
          </div>
        )}
      </div>
    </div>
  );
}
