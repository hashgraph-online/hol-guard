import type { IconType } from "react-icons";
import {
  HiMiniAdjustmentsHorizontal,
  HiMiniClipboardDocumentList,
  HiMiniCircleStack,
  HiMiniDocumentText,
  HiMiniHome,
  HiMiniInbox,
  HiMiniInformationCircle,
  HiMiniKey,
  HiMiniPuzzlePiece,
  HiMiniRocketLaunch,
  HiMiniShieldCheck,
  HiMiniSquares2X2,
  HiMiniGlobeAlt,
} from "react-icons/hi2";

import type { AppView } from "./approval-center-primitives";
import type { GuardUpdateChannelProof, GuardUpdateMode } from "./guard-api";
import type {
  GuardApprovalGatePublicConfig,
  GuardCloudUserProfile,
  GuardUpdatePhase,
  GuardUpdateStatus,
} from "./guard-types";

export type NavigationGroup = "primary" | "manage" | "support";
export type NavigationView = Exclude<AppView, "app-detail" | "audit" | "feed-health" | "workspaces" | "protection-repair">;

export type ShellNavigationItem = {
  href: string;
  label: string;
  shortLabel: string;
  description: string;
  view: NavigationView;
  group: NavigationGroup;
  icon: IconType;
  /** Short status chip rendered beside the label, e.g. a pre-release marker. */
  badge?: string;
};

export type ShellNavigationProps = {
  queuedCount: number;
  view: AppView;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onNavigate: (pathname: string) => void;
  guardVersion?: string | null;
  updateStatus?: GuardUpdateStatus | null;
  onUpdateGuard?: () => void;
  onReinstallGuard?: () => void;
  onSetUpdateChannel?: (channel: "stable" | "alpha", proof?: GuardUpdateChannelProof) => void | Promise<void>;
  onSetUpdateMode?: (mode: GuardUpdateMode, proof?: GuardUpdateChannelProof) => void | Promise<void>;
  updatePhase?: GuardUpdatePhase;
  updateError?: string | null;
  approvalGate?: GuardApprovalGatePublicConfig | null;
  cloudUserProfile?: GuardCloudUserProfile | null;
  workspaceId?: string | null;
  networkAvailable?: boolean;
  /** Clusters is open but Guard has not said whether it is on, so the menu keeps the page's own name and link. */
  networkUnknown?: boolean;
  planName?: string | null;
  planCredits?: string | null;
};

export const SHELL_NAV_ITEMS: readonly ShellNavigationItem[] = [
  {
    href: "/",
    label: "Home",
    shortLabel: "Home",
    description: "Protection overview and next actions",
    view: "home",
    group: "primary",
    icon: HiMiniHome,
  },
  {
    href: "/inbox",
    label: "Inbox",
    shortLabel: "Inbox",
    description: "Actions waiting for a Guard decision",
    view: "inbox",
    group: "primary",
    icon: HiMiniInbox,
  },
  {
    href: "/protect",
    label: "Protect",
    shortLabel: "Protect",
    description: "Apps, integrations, and protection health",
    view: "fleet",
    group: "primary",
    icon: HiMiniShieldCheck,
  },
  {
    href: "/swarm",
    label: "Swarm",
    shortLabel: "Swarm",
    description: "Launch, follow, and direct local agents across projects",
    view: "swarm",
    group: "primary",
    icon: HiMiniSquares2X2,
    badge: "Alpha",
  },
  {
    href: "/clusters",
    label: "Clusters",
    shortLabel: "Clusters",
    description: "Manage local Swarm agents and encrypted Clusters",
    view: "clusters",
    group: "primary",
    icon: HiMiniGlobeAlt,
    badge: "Alpha",
  },
  {
    href: "/cigar",
    label: "Context",
    shortLabel: "Context",
    description: "Local context, setup, sources, and AI app access",
    view: "cigar",
    group: "primary",
    icon: HiMiniCircleStack,
    badge: "Beta",
  },
  {
    href: "/extensions",
    label: "Extensions",
    shortLabel: "Extensions",
    description: "Tools and capabilities protected on this device",
    view: "extensions",
    group: "primary",
    icon: HiMiniPuzzlePiece,
  },
  {
    href: "/policy",
    label: "Rules & exceptions",
    shortLabel: "Rules",
    description: "Remembered decisions, Guard Cloud rules, and exceptions",
    view: "policy",
    group: "manage",
    icon: HiMiniClipboardDocumentList,
  },
  {
    href: "/supply-chain",
    label: "Supply chain",
    shortLabel: "Supply",
    description: "Packages, audits, and feed health",
    view: "supply-chain",
    group: "manage",
    icon: HiMiniSquares2X2,
  },
  {
    href: "/settings",
    label: "Settings",
    shortLabel: "Settings",
    description: "Local Guard preferences and security",
    view: "settings",
    group: "manage",
    icon: HiMiniAdjustmentsHorizontal,
  },
  {
    href: "/vault",
    label: "Vault",
    shortLabel: "Vault",
    description: "Native secrets and future provider connections",
    view: "vault",
    group: "manage",
    icon: HiMiniKey,
  },
  {
    href: "/evidence",
    label: "Evidence",
    shortLabel: "Evidence",
    description: "Receipts, commands, and security insights",
    view: "evidence",
    group: "manage",
    icon: HiMiniDocumentText,
  },
  {
    href: "/releases",
    label: "Releases",
    shortLabel: "Releases",
    description: "Published versions and what each one changed",
    view: "releases",
    group: "support",
    icon: HiMiniRocketLaunch,
  },
  {
    href: "/about",
    label: "About",
    shortLabel: "About",
    description: "Version, support, and diagnostics",
    view: "about",
    group: "support",
    icon: HiMiniInformationCircle,
  },
] as const;

const MOBILE_PRIMARY_VIEWS = new Set<NavigationView>(["home", "inbox", "fleet", "cigar"]);

export const NAVIGATION_GROUPS: ReadonlyArray<{ id: NavigationGroup; label: string }> = [
  { id: "primary", label: "Guard" },
  { id: "manage", label: "Manage" },
  { id: "support", label: "Support" },
];

export function canonicalNavigationView(view: AppView): NavigationView {
  if (view === "app-detail") return "fleet";
  if (view === "audit" || view === "feed-health" || view === "workspaces") return "supply-chain";
  if (view === "protection-repair") return "extensions";
  return view;
}

export function navigationItemForView(view: AppView): ShellNavigationItem {
  const canonical = canonicalNavigationView(view);
  return SHELL_NAV_ITEMS.find((item) => item.view === canonical) ?? SHELL_NAV_ITEMS[0];
}

export function isNavigationItemActive(item: ShellNavigationItem, view: AppView): boolean {
  return item.view === canonicalNavigationView(view);
}

const standaloneItems = SHELL_NAV_ITEMS.filter(item => item.view !== "clusters");
const nestedItems = SHELL_NAV_ITEMS
  .filter(item => item.view !== "swarm")
  .map(item => item.view === "clusters" ? { ...item, href: "/swarm" } : item);

const unknownItems = SHELL_NAV_ITEMS.filter(item => item.view !== "swarm");

export function visibleNavigationItems(networkAvailable = false, networkUnknown = false): readonly ShellNavigationItem[] {
  if (networkAvailable) return nestedItems;
  return networkUnknown ? unknownItems : standaloneItems;
}

export function mobilePrimaryNavigationItems(networkAvailable = false): readonly ShellNavigationItem[] {
  return visibleNavigationItems(networkAvailable).filter((item) => MOBILE_PRIMARY_VIEWS.has(item.view));
}

export function isMobilePrimaryView(view: AppView): boolean {
  return MOBILE_PRIMARY_VIEWS.has(canonicalNavigationView(view));
}

export function queueCountDisplay(count: number): string {
  return count > 99 ? "99+" : String(count);
}

export function queueAriaLabel(count: number): string {
  if (count === 0) return "Inbox, no Guard actions waiting";
  return `Inbox, ${count} Guard ${count === 1 ? "action" : "actions"} waiting`;
}
