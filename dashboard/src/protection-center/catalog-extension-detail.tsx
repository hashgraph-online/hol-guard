import { useCallback, useState, type ComponentProps } from "react";

import { CATALOG_SNAPSHOT_EXPIRED, type CatalogReadModel } from "../extension-catalog-v2";
import { ExtensionControlApiError, type ExtensionCatalogItem, type ExtensionCatalogSummary } from "../extension-controls-api";
import { usePageRead } from "../page-read";
import { ProtectionModuleDetail } from "./protection-module-detail";
import { ExtensionsLoadError, ExtensionsLoadingState } from "./protection-workspace-states";

type DetailState =
  | { kind: "loading"; key: string }
  | { kind: "ready"; key: string; page: string; extension: ExtensionCatalogItem }
  | { kind: "error"; key: string; message: string; stale: boolean };

/**
 * Reads one extension's permissions, rules and MCP tools only when its page
 * opens. The list renders from index summaries and never loads details.
 */
export function CatalogExtensionDetail(props: Omit<ComponentProps<typeof ProtectionModuleDetail>, "extension"> & {
  readModel: CatalogReadModel;
  summary: ExtensionCatalogSummary;
}) {
  const { readModel, summary, ...detailProps } = props;
  const key = `${readModel.catalog_digest}|${summary.extension_id}|${summary.content_revision ?? ""}`;
  const page = `${readModel.catalog_digest}|${summary.extension_id}`;
  const [state, setState] = useState<DetailState>({ kind: "loading", key });
  const extensionId = summary.extension_id;
  // `key` names what is read, so a new content revision reads again.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const read = useCallback(() => readModel.detail(extensionId), [extensionId, key, readModel]);
  // The error card runs the automatic retries, so it stays up while its own retry reads.
  // Details already on screen stay too: the list is read again on its own after Guard
  // recovers, and unmounting the page then would drop changes that are not saved yet.
  const showLoading = () => setState((current) => (
    (current.kind === "error" && current.key === key) || (current.kind === "ready" && current.page === page)
      ? current
      : { kind: "loading", key }
  ));
  const { again } = usePageRead(read, showLoading, (answer) => {
    if ("value" in answer) {
      setState({ kind: "ready", key, page, extension: answer.value });
      return;
    }
    const { error } = answer;
    const stale = error instanceof ExtensionControlApiError && error.code === CATALOG_SNAPSHOT_EXPIRED;
    const message = error instanceof Error ? error.message : "Extension details are unavailable";
    setState((current) => (current.kind === "ready" && current.page === page ? current : { kind: "error", key, stale, message }));
  });
  const { onRefresh } = detailProps;
  const stale = state.kind === "error" && state.stale;
  // A replaced catalog snapshot needs a fresh index before the detail read. An
  // unchanged digest keeps the same read model, so the read is retried as well.
  const retry = useCallback(async () => {
    if (stale) await onRefresh();
    await again();
  }, [again, onRefresh, stale]);

  const current = state.kind === "ready" ? state.page === page : state.key === key;
  if (!current || state.kind === "loading") return <ExtensionsLoadingState label="Loading extension" />;
  if (state.kind === "error") {
    return <ExtensionsLoadError title="Extension details unavailable" detail={state.message} onRetry={retry} />;
  }
  return <ProtectionModuleDetail {...detailProps} extension={state.extension} />;
}
