import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import {
  buildGuardDaemonCandidatePorts,
  GuardDesktopHandoffError,
  normalizeGuardUpdateStatus,
  updateReconnectSucceeded,
} from "./guard-api";
import { AlphaChannelDialog } from "./alpha-update-channel-dialog";
import { GuardUpdatePanel } from "./guard-update-panel";
import {
  GuardUpdateBanner,
  readDismissedDesktopUpdateVersion,
  rememberDismissedDesktopUpdateVersion,
} from "./guard-update-banner";
import {
  DESKTOP_HANDOFF_ALREADY_CURRENT,
  DESKTOP_HANDOFF_FAILED,
  desktopHandoffFailureMessage,
  desktopUpdateBannerModel,
  updateHelpCopy,
} from "./guard-update-copy";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

const normalized = normalizeGuardUpdateStatus({
  current_version: "1.2.3",
  latest_version: "1.2.4",
  installer: "pipx",
  version_check: {
    source: "pypi",
    status: "stale",
    current_version: "1.2.3",
    latest_version: "1.2.4",
    update_available: true,
  },
  auto_updatable: true,
  update_available: true,
  blocked_reason: null,
  update_in_progress: true,
});

assert(normalized.current_version === "1.2.3", "current version should normalize");
assert(normalized.latest_version === "1.2.4", "latest version should normalize");
assert(normalized.installer === "pipx", "installer should normalize");
assert(normalized.update_available === true, "update_available should normalize");
assert(normalized.version_check.update_available === true, "version_check should normalize");
assert(normalized.update_in_progress === true, "update_in_progress should normalize");
assert(normalized.release_channel === "stable", "missing update channel should default to stable");
assert(normalized.update_mode === "automatic", "missing update mode should default to automatic");

const alphaReadyStatus = normalizeGuardUpdateStatus({
  current_version: "1.2.3",
  latest_version: "1.2.4a1",
  installer: "pip",
  version_check: { source: "pypi", status: "stale", current_version: "1.2.3", latest_version: "1.2.4a1", update_available: true },
  auto_updatable: true,
  update_available: true,
  blocked_reason: null,
  release_channel: "alpha",
});

const alphaMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: alphaReadyStatus,
    onSetUpdateChannel: () => undefined,
  }),
);
assert(alphaMarkup.includes('aria-label="Alpha updates enabled"'), "sidebar should show the active alpha channel");
assert(alphaMarkup.includes('aria-label="Manage alpha updates"'), "sidebar should expose a compact alpha settings control");
assert(alphaMarkup.includes('data-testid="guard-alpha-updates-control"'), "alpha settings should stay findable as a dedicated control");
assert(!alphaMarkup.includes("Alpha updates enabled</button>"), "active alpha status should not render as a wide text button");
assert(!alphaMarkup.includes('type="checkbox"'), "sidebar should open alpha confirmation instead of toggling immediately");
assert(alphaMarkup.includes("min-h-8") && !alphaMarkup.includes("min-h-11") && !alphaMarkup.includes("min-h-6") && !alphaMarkup.includes("w-full"), "Local Guard update controls stay compact inline rows with uniform 32px targets, not full-width blocks");
assert(alphaMarkup.includes("1.2.4a1 is ready") && alphaMarkup.includes("Restarts briefly. Approvals stay saved."), "update-ready copy keeps the version line and reassurance together");
assert(alphaMarkup.includes('<span class="text-[11px] font-semibold leading-4">Manage</span>'), "control labels carry font sizing on an inner span the button reset cannot override");

const alphaUpdateMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: alphaReadyStatus,
    onUpdateGuard: () => undefined,
    onSetUpdateChannel: () => undefined,
  }),
);
assert(alphaUpdateMarkup.includes('aria-label="Update Guard to the latest version"') && alphaUpdateMarkup.includes(">Update</span></button>"), "update-ready state pairs the version line with a compact inline Update action");
assert(alphaUpdateMarkup.includes("[overflow-wrap:anywhere]") && !alphaUpdateMarkup.includes("min-w-0 truncate"), "the ready-version label wraps long release strings instead of clipping them");

const updateModeMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({ ...alphaReadyStatus, update_mode: "ask" }),
    onSetUpdateMode: () => undefined,
  }),
);
assert(updateModeMarkup.includes("Ask before installing"), "the update panel should expose the saved Core update mode");

const longVersion = "3.0.111a1.dev456+g1a2b3c4d5e6";
const longVersionMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    guardVersion: "3.0.110",
    updateStatus: normalizeGuardUpdateStatus({ ...alphaReadyStatus, current_version: "3.0.110", latest_version: longVersion, version_check: { source: "pypi", status: "stale", current_version: "3.0.110", latest_version: longVersion, update_available: true } }),
    onUpdateGuard: () => undefined,
    onSetUpdateChannel: () => undefined,
  }),
);
assert(longVersionMarkup.includes("v3.0.110") && longVersionMarkup.includes(`${longVersion} is ready`), "long release strings render in full on both the version and ready-version lines");

const loadingMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    onSetUpdateChannel: () => undefined,
  }),
);
assert(loadingMarkup.includes("Try alpha updates"), "sidebar should expose the alpha confirmation while version status loads");

const rememberedChannelStorage = {
  getItem(key: string): string | null {
    return key === "guard-update-channel" ? "alpha" : null;
  },
  setItem: () => undefined,
};
Object.assign(globalThis, {
  window: {
    sessionStorage: rememberedChannelStorage,
    localStorage: rememberedChannelStorage,
  },
});
const rememberedAlphaMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    onSetUpdateChannel: () => undefined,
  }),
);
assert(
  rememberedAlphaMarkup.includes('aria-label="Alpha updates enabled"'),
  "sidebar should retain a confirmed alpha channel while status is unavailable",
);

const alphaDialogMarkup = renderToStaticMarkup(
  createElement(AlphaChannelDialog, {
    useAlpha: false,
    pending: false,
    error: "Guard could not change the update channel. Try again.",
    approvalGate: null,
    approvalPassword: "",
    approvalTotpCode: "",
    onClose: () => undefined,
    onConfirm: () => undefined,
    onApprovalPasswordChange: () => undefined,
    onApprovalTotpCodeChange: () => undefined,
  }),
);
assert(alphaDialogMarkup.includes("Try alpha updates"), "alpha dialog should explain the selected release channel");
assert(alphaDialogMarkup.includes("This does not install an update immediately."), "alpha dialog should separate enrollment from updating");
assert(alphaDialogMarkup.includes("Enable alpha updates"), "alpha dialog should require explicit confirmation");
assert(alphaDialogMarkup.includes("Guard could not change the update channel"), "channel errors should remain inside the dialog");

const stableDialogMarkup = renderToStaticMarkup(
  createElement(AlphaChannelDialog, {
    useAlpha: true,
    pending: false,
    error: null,
    approvalGate: null,
    approvalPassword: "",
    approvalTotpCode: "",
    onClose: () => undefined,
    onConfirm: () => undefined,
    onApprovalPasswordChange: () => undefined,
    onApprovalTotpCodeChange: () => undefined,
  }),
);
assert(stableDialogMarkup.includes("Return to stable updates"), "alpha users should be able to return to stable updates");
assert(stableDialogMarkup.includes("Use stable updates"), "stable fallback should require explicit confirmation");

const protectedAlphaDialogMarkup = renderToStaticMarkup(
  createElement(AlphaChannelDialog, {
    useAlpha: false,
    pending: false,
    error: null,
    approvalGate: {
      enabled: true,
      configured: true,
      cooldown_seconds: 0,
      cooldown_active: false,
      cooldown_expires_at: null,
      locked_until: null,
      fail_closed: false,
      strict_all_decisions: false,
      totp_enabled: true,
    },
    approvalPassword: "",
    approvalTotpCode: "",
    onClose: () => undefined,
    onConfirm: () => undefined,
    onApprovalPasswordChange: () => undefined,
    onApprovalTotpCodeChange: () => undefined,
  }),
);
assert(protectedAlphaDialogMarkup.includes("Authenticator code"), "protected alpha enrollment should collect a TOTP proof");

const blocked = normalizeGuardUpdateStatus({
  auto_updatable: false,
  update_available: false,
  blocked_reason: "Local install only",
});

assert(blocked.auto_updatable === false, "auto_updatable false should normalize");
assert(blocked.blocked_reason === "Local install only", "blocked_reason should normalize");
assert(blocked.current_version === "unknown", "missing current_version should default to unknown");

const recovery = normalizeGuardUpdateStatus({
  current_version: "1.0.0",
  auto_updatable: false,
  update_available: false,
  blocked_reason: "This install was set up from a local folder. Re-run your usual local install command instead.",
  recovery_reinstall_available: true,
  recovery_reinstall_command: "pipx install --force hol-guard",
});

assert(recovery.recovery_reinstall_available === true, "recovery_reinstall_available should pass through when true");
assert(
  recovery.recovery_reinstall_command === "pipx install --force hol-guard",
  "recovery_reinstall_command should pass through",
);

const currentLocalWheelMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "2.0.855",
      latest_version: "2.0.855",
      auto_updatable: false,
      update_available: false,
      version_check: {
        source: "pypi",
        status: "current",
        current_version: "2.0.855",
        latest_version: "2.0.855",
        update_available: false,
      },
      blocked_reason:
        "This install was set up from a local wheel. Re-run `hol-guard update --wheel <wheel-or-directory>` or your usual local install command instead.",
      recovery_reinstall_available: true,
    }),
    onReinstallGuard: () => undefined,
  }),
);

assert(
  !currentLocalWheelMarkup.includes("Reinstall from PyPI"),
  "current local wheel installs should not keep showing the PyPI recovery CTA",
);
assert(
  !currentLocalWheelMarkup.includes("automatic updates are off"),
  "current local wheel installs should not keep showing the recovery warning",
);

const staleLocalWheelMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "2.0.855",
      latest_version: "2.0.856",
      auto_updatable: false,
      update_available: false,
      version_check: {
        source: "pypi",
        status: "stale",
        current_version: "2.0.855",
        latest_version: "2.0.856",
        update_available: true,
      },
      blocked_reason:
        "This install was set up from a local wheel. Re-run `hol-guard update --wheel <wheel-or-directory>` or your usual local install command instead.",
      recovery_reinstall_available: true,
    }),
    onReinstallGuard: () => undefined,
  }),
);

assert(
  staleLocalWheelMarkup.includes("This install came from a local wheel"),
  "stale local wheel installs should explain the real install source",
);
assert(
  staleLocalWheelMarkup.includes("Reinstall from PyPI"),
  "stale local wheel installs should keep the PyPI recovery CTA",
);

const staleLocalFolderMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "2.0.855",
      latest_version: "2.0.856",
      auto_updatable: false,
      update_available: false,
      version_check: {
        source: "pypi",
        status: "stale",
        current_version: "2.0.855",
        latest_version: "2.0.856",
        update_available: true,
      },
      blocked_reason:
        "This install was set up from a local folder. Re-run your usual local install command instead.",
      recovery_reinstall_available: true,
    }),
    onReinstallGuard: () => undefined,
  }),
);

assert(
  staleLocalFolderMarkup.includes("This install came from a local folder"),
  "stale local folder installs should keep the folder-specific recovery copy",
);

const noRecovery = normalizeGuardUpdateStatus({
  auto_updatable: false,
  update_available: false,
  blocked_reason: "This install was set up from local source code.",
});

assert(
  noRecovery.recovery_reinstall_available === undefined,
  "editable installs must not expose recovery_reinstall_available",
);
assert(
  noRecovery.recovery_reinstall_command === undefined,
  "editable installs must not expose recovery_reinstall_command",
);

const candidatePorts = buildGuardDaemonCandidatePorts(5474);
assert(candidatePorts.length === 25, "candidate port scan should probe 25 ports");
assert(candidatePorts[0] === 5474, "candidate ports should start from the preferred port");

const staleReconnectStatus = normalizeGuardUpdateStatus({
  current_version: "2.0.741",
  latest_version: "2.0.743",
  installer: "pipx",
  version_check: {
    source: "pypi",
    status: "stale",
    current_version: "2.0.741",
    latest_version: "2.0.743",
    update_available: true,
  },
  auto_updatable: true,
  update_available: true,
  update_in_progress: false,
});

assert(
  updateReconnectSucceeded(staleReconnectStatus, {
    expectedPreviousVersion: "2.0.741",
    expectedLatestVersion: "2.0.743",
    sawUpdateInProgress: true,
  }) === true,
  "reconnect should succeed after update cycle when install remains stale",
);
assert(
  updateReconnectSucceeded(staleReconnectStatus, {
    expectedPreviousVersion: "2.0.741",
    expectedLatestVersion: "2.0.743",
    sawUpdateInProgress: false,
  }) === false,
  "reconnect should wait until update cycle starts",
);

const suppressed = normalizeGuardUpdateStatus({
  current_version: "2.0.741",
  latest_version: "2.0.743",
  auto_updatable: true,
  update_available: true,
  update_suppressed: true,
  retry_command: "pipx install --force hol-guard",
  update_attempt_message: "HOL Guard 2.0.741 is behind PyPI 2.0.743 after the update attempt.",
});

assert(suppressed.update_suppressed === true, "update_suppressed should normalize");
assert(suppressed.retry_command === "pipx install --force hol-guard", "retry_command should normalize");

const plannerRetry = normalizeGuardUpdateStatus({
  current_version: "2.0.741",
  latest_version: "2.0.743",
  auto_updatable: true,
  update_available: true,
  update_attempt_message: "Guard could not verify the pending release.",
});
assert(plannerRetry.update_suppressed !== true, "a planner refusal should still allow explicit retry");
assert(
  updateHelpCopy(plannerRetry, "idle") === "Guard could not verify the pending release.",
  "the planner refusal should be visible even when a retry is available",
);

const attemptedAt = "2026-12-14T12:00:00+00:00";
const completedPlannerAttempt = normalizeGuardUpdateStatus({
  ...plannerRetry,
  update_attempt_started_at: attemptedAt,
  update_in_progress: false,
});
const plannerReconnect = {
  expectedPreviousVersion: "2.0.741",
  expectedLatestVersion: "2.0.743",
  sawUpdateInProgress: false,
  scheduledStartedAt: attemptedAt,
};
assert(
  updateReconnectSucceeded(completedPlannerAttempt, plannerReconnect),
  "reconnect should finish when the authenticated daemon reports this completed attempt",
);
assert(
  !updateReconnectSucceeded(completedPlannerAttempt, { ...plannerReconnect, scheduledStartedAt: "older" }),
  "an older attempt cannot complete the reconnect",
);
assert(
  !updateReconnectSucceeded({ ...completedPlannerAttempt, update_in_progress: true }, plannerReconnect),
  "a running attempt must not complete the reconnect",
);

const currentSeriesMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "3.0.0a239",
      latest_version: "3.0.0a239",
      installer: "desktop",
      version_check: {
        source: "desktop_core",
        status: "current",
        current_version: "3.0.0a239",
        latest_version: "3.0.0a239",
        update_available: false,
      },
      auto_updatable: true,
      update_available: false,
      blocked_reason: null,
      release_channel: "alpha",
    }),
    onUpdateGuard: () => undefined,
  }),
);
assert(currentSeriesMarkup.includes("v3.0.0a239"), "desktop current version should stay visible");
assert(!currentSeriesMarkup.includes("Update Guard"), "desktop should not offer Update Guard when this train is current");

const failedUpdateMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updatePhase: "error",
    updateError: "This Core build is not available for Desktop yet. The installed version stays in place.",
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "3.0.0a239",
      latest_version: "3.0.0a239",
      installer: "desktop",
      auto_updatable: true,
      update_available: false,
    }),
  }),
);
assert(
  failedUpdateMarkup.includes("This Core build is not available for Desktop yet"),
  "failed desktop updates should show the recovery copy",
);
assert(
  failedUpdateMarkup.includes("The installed version stays in place"),
  "failed desktop updates should say the current install remains",
);

// Embedded in the HOL Guard Desktop window, the panel must defer updates to
// the app's own updater instead of offering a second, competing action.
const priorWindow = (globalThis as { window?: unknown }).window;
Object.assign(globalThis, {
  window: {
    location: { search: "?desktop_embed=1", hash: "" },
    sessionStorage: rememberedChannelStorage,
    localStorage: rememberedChannelStorage,
  },
});
const embeddedMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "3.0.0a239",
      latest_version: "3.0.0a241",
      installer: "desktop",
      version_check: { source: "desktop_core", status: "stale", current_version: "3.0.0a239", latest_version: "3.0.0a241", update_available: true },
      auto_updatable: true,
      update_available: true,
      blocked_reason: null,
    }),
    onUpdateGuard: () => undefined,
  }),
);
assert(!embeddedMarkup.includes("Update Guard"), "embedded dashboard must not offer its own Update Guard button");
assert(
  embeddedMarkup.includes("Check for Updates in the HOL Guard menu-bar"),
  "embedded dashboard should point at the app's updater",
);
assert(embeddedMarkup.includes("v3.0.0a239"), "embedded dashboard should still show the running version");

// Internal navigation replaces the URL with routes that drop desktop_embed;
// once the handoff was seen, the dashboard stays embedded for the session.
const embeddedNavigationStatus = normalizeGuardUpdateStatus({
  current_version: "3.0.0a239",
  latest_version: "3.0.0a241",
  installer: "desktop",
  version_check: { source: "desktop_core", status: "stale", current_version: "3.0.0a239", latest_version: "3.0.0a241", update_available: true },
  auto_updatable: true,
  update_available: true,
  blocked_reason: null,
});
Object.assign(globalThis, {
  window: {
    location: { href: "http://127.0.0.1:5474/about", search: "", hash: "" },
    sessionStorage: rememberedChannelStorage,
    localStorage: rememberedChannelStorage,
  },
});
const navigatedMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: embeddedNavigationStatus,
    onUpdateGuard: () => undefined,
  }),
);
assert(!navigatedMarkup.includes("Update Guard"), "navigation inside the embedded dashboard must not restore the Update Guard button");

// A recovery-reinstall prompt inside the Desktop window must not point at the
// hidden PyPI reinstall action.
Object.assign(globalThis, {
  window: {
    location: { href: "http://127.0.0.1:5474/", search: "?desktop_embed=1", hash: "" },
    sessionStorage: rememberedChannelStorage,
    localStorage: rememberedChannelStorage,
  },
});
const reinstallMarkup = renderToStaticMarkup(
  createElement(GuardUpdatePanel, {
    updateStatus: normalizeGuardUpdateStatus({
      current_version: "3.0.0a239",
      latest_version: "3.0.0a241",
      installer: "desktop",
      auto_updatable: false,
      update_available: false,
      recovery_reinstall_available: true,
      blocked_reason: "This install came from a local wheel whose source file is no longer available, so automatic updates are off.",
    }),
    onReinstallGuard: () => undefined,
  }),
);
assert(!reinstallMarkup.includes("Reinstall from PyPI"), "embedded dashboard must not offer its own reinstall button");
assert(
  reinstallMarkup.includes("Check for Updates in the HOL Guard menu bar"),
  "embedded reinstall prompt should point at the app first",
);

// The embedded banner is the prominent announcement the sidebar panel
// cannot be: it names the ready version and hands the update to the app.
const bannerStatus = normalizeGuardUpdateStatus({
  current_version: "3.53.0a4",
  latest_version: "3.53.0a5",
  installer: "desktop",
  version_check: { source: "desktop_core", status: "stale", current_version: "3.53.0a4", latest_version: "3.53.0a5", update_available: true },
  auto_updatable: true,
  update_available: true,
  blocked_reason: null,
  release_channel: "alpha",
});
const bannerModel = desktopUpdateBannerModel(bannerStatus, true, null);
if (bannerModel === null) {
  throw new Error("embedded dashboard with a ready update should produce a banner model");
}
assert(bannerModel.title.includes("3.53.0a5 is ready"), "banner title should name the ready version");
assert(
  desktopUpdateBannerModel(bannerStatus, false, null) === null,
  "standalone dashboard should not use the Desktop banner",
);
assert(
  desktopUpdateBannerModel(bannerStatus, true, "3.53.0a5") === null,
  "dismissing one version should hide its banner",
);
assert(
  desktopUpdateBannerModel(bannerStatus, true, "3.53.0a4") !== null,
  "dismissing an older version must not hide a newer banner",
);
assert(
  desktopUpdateBannerModel({ ...bannerStatus, update_available: false }, true, null) === null,
  "no banner without an available update",
);
assert(
  desktopUpdateBannerModel({ ...bannerStatus, update_suppressed: true }, true, null) === null,
  "a suppressed update stays quiet instead of re-announcing",
);

// Dismissal storage keeps one version: dismissing a newer release after an
// older one must restore the newer version, not whichever key sorts first.
const dismissalStore = new Map<string, string>();
Object.assign(globalThis, {
  window: {
    location: { href: "http://127.0.0.1:5474/", search: "?desktop_embed=1", hash: "" },
    sessionStorage: {
      getItem: (key: string) => dismissalStore.get(key) ?? null,
      setItem: (key: string, value: string) => {
        dismissalStore.set(key, value);
      },
    },
    localStorage: rememberedChannelStorage,
  },
});
rememberDismissedDesktopUpdateVersion("3.53.0a5");
rememberDismissedDesktopUpdateVersion("3.53.0a6");
assert(
  readDismissedDesktopUpdateVersion() === "3.53.0a6",
  "dismissal should restore the most recently dismissed version",
);
assert(
  desktopUpdateBannerModel({ ...bannerStatus, latest_version: "3.53.0a6" }, true, readDismissedDesktopUpdateVersion()) === null,
  "a reloaded dashboard should keep the newest dismissal dismissed",
);

const bannerMarkup = renderToStaticMarkup(
  createElement(GuardUpdateBanner, {
    model: bannerModel,
    onDismiss: () => undefined,
  }),
);
assert(bannerMarkup.includes("HOL Guard 3.53.0a5 is ready"), "banner should announce the ready version");
assert(bannerMarkup.includes("Update in the app"), "banner action should hand off to the app updater");
assert(bannerMarkup.includes("Not now"), "banner should offer a per-version dismissal");
assert(
  bannerMarkup.includes("Your approvals and settings stay saved."),
  "banner should reassure that approvals survive the update",
);

(globalThis as { window?: unknown }).window = priorWindow;

// A hand-off failure names what happened. Only an unanswered request
// "did not reach the app"; a refusal from Guard carries its own reason.
assert(
  desktopHandoffFailureMessage(new TypeError("Failed to fetch")) === DESKTOP_HANDOFF_FAILED,
  "a network failure should say the request did not reach the app",
);
assert(
  desktopHandoffFailureMessage(new DOMException("The operation was aborted.", "AbortError")) === DESKTOP_HANDOFF_FAILED,
  "a timed-out request should say the request did not reach the app",
);
assert(
  desktopHandoffFailureMessage(
    new GuardDesktopHandoffError("Guard is already on the latest version.", "update_not_available", 400),
  ) === DESKTOP_HANDOFF_ALREADY_CURRENT,
  "an already-current refusal should not claim the request was lost",
);
const unmanagedMessage = desktopHandoffFailureMessage(
  new GuardDesktopHandoffError("This install is not managed by the HOL Guard app.", "desktop_handoff_unavailable", 400),
);
assert(
  unmanagedMessage.startsWith("This install is not managed by the HOL Guard app.") &&
    !unmanagedMessage.includes("did not reach"),
  "a daemon refusal should show the daemon's reason",
);
assert(
  desktopHandoffFailureMessage(new GuardDesktopHandoffError("  ", "desktop_handoff_failed", 500)) === DESKTOP_HANDOFF_FAILED,
  "an empty daemon reason should fall back to the menu-bar route",
);

console.log("guard-update.test.ts: all tests passed");
