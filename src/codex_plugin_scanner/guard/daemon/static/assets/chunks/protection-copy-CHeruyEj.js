const PROTECTION_TERMS = {
  pageTitle: "Extensions"
};
function looksLikeUnauthorizedSession(message) {
  const lower = message.trim().toLowerCase();
  if (!lower || lower === "unauthorized" || lower.includes("unauthorized") || lower.includes("session")) return true;
  return /(^|[^0-9])401([^0-9]|$)/.test(lower);
}
const LOAD_ERROR_COPY = {
  catalog_read_model_unavailable: {
    title: "Guard cannot open your extension list",
    detail: "Guard is running on this device but could not open the extension list it keeps locally. Quit HOL Guard and open it again. If the page still cannot load, install the latest version."
  },
  catalog_read_transport_failed: {
    title: "Guard stopped answering while the list loaded",
    detail: "The connection to Guard on this device ended before the extension list finished loading."
  },
  catalog_snapshot_expired: {
    title: "The extension list changed while it loaded",
    detail: "Guard rebuilt the extension list while this page was reading it, so this page never finished loading. Load it again to read the rebuilt list."
  },
  catalog_read_preparation_failed: {
    title: "Guard cannot rebuild your extension list",
    detail: "Guard on this device has failed to rebuild its extension list on every recent attempt, so waiting or loading the page again will not clear it. Install the latest version of HOL Guard. Guard writes the reason to its log file at ~/.hol-guard/logs/daemon.log."
  },
  catalog_snapshot_mismatch: {
    title: "Guard's parts are on different versions",
    detail: "The background service and the protection runtime on this device come from different versions of Guard, so neither can answer for the other's extension list. Install the latest version of HOL Guard to put them back in step."
  }
};
function looksLikeReasonCode(message) {
  return /^[a-z0-9]+(?:_[a-z0-9]+)+$/.test(message);
}
function protectionCenterLoadError(message) {
  const trimmed = message.trim();
  if (looksLikeUnauthorizedSession(trimmed)) {
    return {
      title: "This view needs a signed local session",
      detail: "Open Extensions from the local Guard dashboard and try again after Guard signs this session."
    };
  }
  const known = LOAD_ERROR_COPY[trimmed];
  if (known) return { ...known, reference: trimmed };
  if (looksLikeReasonCode(trimmed)) {
    return {
      title: "Extensions unavailable",
      detail: "Guard could not load your extension settings on this device. If trying again does not help, quit HOL Guard and open it again.",
      reference: trimmed
    };
  }
  return {
    title: "Extensions unavailable",
    detail: trimmed || "Guard could not load your extension settings on this device."
  };
}
export {
  PROTECTION_TERMS as P,
  protectionCenterLoadError as p
};
