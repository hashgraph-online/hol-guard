import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";

import { ShellNavigation } from "./shell-navigation";
import {
  canonicalNavigationView,
  isMobilePrimaryView,
  mobilePrimaryNavigationItems,
  navigationItemForView,
  queueAriaLabel,
  queueCountDisplay,
  SHELL_NAV_ITEMS,
} from "./shell-navigation-model";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

function source(path: string): string {
  return readFileSync(new URL(path, import.meta.url), "utf8");
}

function stylesheetImports(path: string): string[] {
  return [...source(path).matchAll(/@import "\.\/([^"]+)";/g)].map((match) => match[1]);
}

/* The size-limited partials are the stylesheet; read them in import order so the
 * assertions see the same cascade the build does. */
function stylesheet(path: string): string {
  return stylesheetImports(path)
    .map((name) => source(`./${name}`))
    .join("\n");
}

assert(SHELL_NAV_ITEMS.length === 14, "The shell exposes every top-level Guard destination");
assert(
  new Set(SHELL_NAV_ITEMS.map((item) => item.href)).size === SHELL_NAV_ITEMS.length,
  "Top-level navigation destinations are unique",
);
assert(
  mobilePrimaryNavigationItems().map((item) => item.view).join(",") === "home,inbox,fleet,cigar",
  "Compact screens keep the four highest-frequency sections one tap away",
);
assert(
  SHELL_NAV_ITEMS.map((item) => item.view).join(",") ===
    "home,inbox,fleet,swarm,networks,cigar,extensions,policy,supply-chain,settings,vault,evidence,releases,about",
  "Swarm, Networks, Context, and Vault are available beside the existing Guard destinations",
);
assert(
  navigationItemForView("cigar").label === "Context" &&
    navigationItemForView("cigar").shortLabel === "Context",
  "The sidebar introduces CIGAR as Context while the workspace keeps its identity",
);
assert(
  navigationItemForView("cigar").badge === "Beta",
  "The Context entry carries a Beta status chip",
);
assert(
  navigationItemForView("swarm").badge === "Alpha",
  "The Swarm entry carries an Alpha status chip",
);
assert(
  SHELL_NAV_ITEMS.every((item) => item.badge === undefined || item.view === "cigar" || item.view === "swarm" || item.view === "networks"),
  "Only prerelease workspaces carry navigation status chips",
);
assert(
  SHELL_NAV_ITEMS.find((item) => item.view === "extensions")?.group === "primary" &&
    SHELL_NAV_ITEMS.find((item) => item.view === "evidence")?.group === "manage",
  "Extensions lives in the Guard group while Evidence sits with the Manage surfaces",
);
assert(
  canonicalNavigationView("app-detail") === "fleet",
  "App detail routes stay anchored to Protect",
);
assert(
  canonicalNavigationView("audit") === "supply-chain" &&
    canonicalNavigationView("feed-health") === "supply-chain" &&
    canonicalNavigationView("workspaces") === "supply-chain",
  "Supply-chain subroutes keep their parent destination active",
);
assert(
  canonicalNavigationView("protection-repair") === "extensions",
  "Repair protection stays inside Extensions without a new navigation item",
);
assert(
  navigationItemForView("settings").label === "Settings",
  "The current section can be described without a select input",
);
assert(isMobilePrimaryView("home"), "Home belongs in compact primary navigation");
assert(!isMobilePrimaryView("settings"), "Settings is reached through the More surface on compact screens");
assert(queueCountDisplay(104) === "99+", "Large queue counts remain compact");
assert(
  queueAriaLabel(1) === "Inbox, 1 Guard action waiting" &&
    queueAriaLabel(0) === "Inbox, no Guard actions waiting",
  "Queue announcements use useful singular and empty-state copy",
);

const markup = renderToStaticMarkup(
  <ShellNavigation
    queuedCount={104}
    view="settings"
    collapsed={false}
    onToggleCollapse={() => undefined}
    onNavigate={() => undefined}
  />,
);

assert(!markup.includes("<select"), "Responsive shell navigation never collapses into a select input");
assert(
  markup.includes('data-testid="guard-shell-mobile-header"') &&
    markup.includes('data-testid="mobile-bottom-navigation"') &&
    markup.includes('data-testid="guard-shell-sidebar"'),
  "One semantic shell renders mobile, rail, and wide navigation surfaces for CSS to adapt",
);
assert(
  markup.includes('data-testid="mobile-navigation-trigger"') &&
    markup.includes('data-testid="compact-navigation-trigger"') &&
    markup.includes('aria-controls="guard-navigation-drawer"'),
  "Mobile and medium-width layouts expose the same full navigation drawer",
);
assert(
  markup.includes('data-navigation-item="settings"') && markup.includes('aria-current="page"'),
  "The active destination remains visible while the window changes size",
);
assert(
  markup.includes('data-navigation-item="cigar"') &&
    markup.includes('aria-label="Context"') &&
    markup.includes('guard-shell-navigation-link__flag" aria-hidden="true">Beta</span>'),
  "The sidebar labels the CIGAR workspace Context and marks it Beta without changing its announced name",
);
assert(
  markup.includes('title="Context"'),
  "The collapsed rail keeps the Context name as its tooltip",
);
assert(
  markup.includes("104 local actions need a Guard decision.") &&
    markup.includes("Open Inbox") &&
    markup.includes("guard-shell-status-action"),
  "Local Guard status keeps compact body copy and a short Inbox action",
);
assert(
  !markup.includes("Open Inbox to review.") &&
    !markup.includes("underline underline-offset") &&
    !markup.includes("guard-quiet-link"),
  "Queue status copy is not a wrapping underlined paragraph",
);
assert(
  markup.includes('aria-label="Primary Guard sections"') &&
    markup.includes('aria-label="More Guard sections"'),
  "Compact navigation has explicit primary and overflow semantics",
);

const css = stylesheet("./shell-navigation.css");
const drawerSource = source("./shell-navigation-drawer.tsx");
const layoutSource = source("./approval-center-layout.tsx");
const appSource = source("./app.tsx");
const responsiveSource = source("./responsive-layout.css");
const mainSource = source("./main.tsx");

assert(
  css.includes("@media (min-width: 48rem)") && css.includes("@media (min-width: 80rem)"),
  "The shell has distinct compact, rail, and expanded breakpoints",
);
assert(
  css.includes("env(safe-area-inset-bottom)") && css.includes("min-height: 2.75rem"),
  "Mobile navigation accounts for safe areas and 44px interaction targets",
);
assert(
  css.includes("@media (prefers-reduced-motion: reduce)") &&
    css.includes("@media (forced-colors: active)"),
  "Motion and high-contrast preferences remain supported",
);
assert(
  drawerSource.includes('role="dialog"') &&
    drawerSource.includes('aria-modal="true"') &&
    drawerSource.includes('event.key === "Escape"') &&
    drawerSource.includes("dataset.guardModalOpen") &&
    drawerSource.includes('event.key !== "Tab"') &&
    drawerSource.includes('setAttribute("inert", "")'),
  "The full navigation drawer traps focus, closes with Escape, and makes the background inert",
);
assert(
  layoutSource.includes("<ShellNavigation") &&
    layoutSource.includes('className="guard-shell-content flex flex-col"') &&
    layoutSource.includes("onSetUpdateChannel={onSetUpdateChannel}") &&
    !layoutSource.includes("<ShellHeader") &&
    !layoutSource.includes("<ShellSidebar"),
  "The application layout is driven by the adaptive shell instead of the legacy header and sidebar",
);
assert(
  drawerSource.includes("onSetUpdateChannel={props.onSetUpdateChannel}"),
  "The navigation drawer keeps the alpha update control",
);
assert(
  layoutSource.includes("useGuardUpdate({ onReconnected: props.onGuardReconnected })") &&
    !layoutSource.includes("enableUpdateStatus") &&
    !appSource.includes("enableUpdateStatus"),
  "Update status stays enabled on every view so the Update action cannot disappear on Inbox",
);

const alphaMarkup = renderToStaticMarkup(
  <ShellNavigation
    queuedCount={0}
    view="home"
    collapsed={false}
    onToggleCollapse={() => undefined}
    onNavigate={() => undefined}
    onSetUpdateChannel={() => undefined}
  />,
);
assert(
  alphaMarkup.includes("Try alpha updates") &&
    alphaMarkup.includes('data-testid="guard-alpha-updates-control"'),
  "Local Guard exposes a tap-sized control to enable alpha updates",
);
assert(
  !markup.includes("Try alpha updates"),
  "Alpha enrollment stays hidden when the channel handler is not wired",
);
const stableNetworkMarkup = renderToStaticMarkup(
  <ShellNavigation
    queuedCount={0}
    view="home"
    collapsed={false}
    onToggleCollapse={() => undefined}
    onNavigate={() => undefined}
    networkAvailable={false}
  />,
);
assert(!stableNetworkMarkup.includes('data-navigation-item="networks"'), "Stable builds hide Network navigation");
assert(stableNetworkMarkup.includes('data-navigation-item="swarm"'), "Standalone Swarm remains available");
const enabledNetworkMarkup = renderToStaticMarkup(
  <ShellNavigation
    queuedCount={0}
    view="networks"
    collapsed={false}
    onToggleCollapse={() => undefined}
    onNavigate={() => undefined}
    networkAvailable
  />,
);
assert(enabledNetworkMarkup.includes('data-navigation-item="networks"'), "Enabled alpha builds show Network navigation");
assert(!enabledNetworkMarkup.includes('data-navigation-item="swarm"'), "Swarm has only one navigation owner");
assert(
  mainSource.indexOf('import "./shell-navigation.css"') <
    mainSource.indexOf('import "./responsive-layout.css"'),
  "Shell layout loads before workspace-level responsive corrections",
);
assert(
  !responsiveSource.includes("min-width: 64rem) and (max-width: 79.999rem"),
  "Workspace CSS no longer swaps the desktop sidebar for a select-based header",
);

const stylesSource = stylesheet("./styles.css");
const documentSource = source("../index.html");

assert(
  documentSource.includes("viewport-fit=cover"),
  "The viewport opts into cover so env(safe-area-inset-*) resolves on notched phones",
);
assert(
  documentSource.includes('name="color-scheme" content="light"'),
  "The document declares its scheme up front so a dark in-app browser cannot flash a mismatched canvas",
);
assert(
  documentSource.includes('name="theme-color" content="#2d75db"'),
  "The webview chrome tint matches the mobile header instead of leaving a pale seam",
);
assert(
  stylesSource.includes("-webkit-tap-highlight-color: transparent"),
  "Taps do not paint the WKWebView default highlight over the navigation",
);
/* Compare without comments or whitespace so a reformatted rule cannot slip past. */
const compactStyles = stylesSource.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\s+/g, "");
const touchRootOverscroll = "@media(hover:none)and(pointer:coarse){html{overscroll-behavior-y:none;}}";
assert(
  compactStyles.includes(touchRootOverscroll),
  "Root overscroll is suppressed on the root element, the only value that reaches the viewport, on touch screens",
);
assert(
  !/(?:^|[;{}])[^;{}]*(?::root|(?<![\w.#-])html)(?![\w-])[^;{}]*\{[^{}]*overscroll-behavior(?:-y)?:/.test(compactStyles.replace(touchRootOverscroll, "")),
  "Root overscroll is never set for mouse pointers: WebKitGTK then drops wheel scrolling on the whole page",
);
assert(
  layoutSource.includes('className="min-h-dvh bg-white text-brand-dark"'),
  "The mounted page wrapper tracks the dynamic viewport instead of forcing 100vh under the shell",
);
assert(
  stylesSource.includes("min-height: 100dvh"),
  "Document height follows the dynamic viewport so collapsing webview chrome leaves no white band",
);
assert(
  !css.includes("backdrop-filter"),
  "Fixed shell surfaces stay opaque: a blurred backdrop re-samples every scroll frame and flashes white in WKWebView",
);
assert(
  css.includes("min-height: calc(100dvh - var(--guard-shell-mobile-header-block))") &&
    css.includes("padding: max(0.5rem, env(safe-area-inset-top))"),
  "The sticky mobile header reserves the top safe area and the content height accounts for it",
);
assert(
  css.includes("@media (hover: hover)") &&
    css.includes(".guard-shell-navigation-link--bottom:active"),
  "Touch navigation uses active feedback instead of a hover state that sticks after a tap",
);

assert(
  css.includes("width: calc(var(--guard-shell-rail-width) + env(safe-area-inset-left))") &&
    css.includes("padding-left: calc(var(--guard-shell-rail-width) + env(safe-area-inset-left))") &&
    css.includes("width: calc(var(--guard-shell-sidebar-width) + env(safe-area-inset-left))") &&
    css.includes("padding-left: calc(var(--guard-shell-sidebar-width) + env(safe-area-inset-left))"),
  "A notched phone in landscape is wider than 48rem, so the persistent rail and its content offset both clear the left inset",
);
assert(
  css.includes("padding-right: env(safe-area-inset-right)") &&
    css.includes("padding-bottom: env(safe-area-inset-bottom)"),
  "The desktop layout keeps workspace content clear of the right inset and home indicator",
);

const bottomSelected = '.guard-shell-navigation-link--bottom[data-active="true"] {';
const bottomSelectedPressed = '.guard-shell-navigation-link--bottom[data-active="true"]:active {';
const drawerSelected = '.guard-shell-navigation-link--drawer[data-active="true"] {';
const drawerSelectedPressed = '.guard-shell-navigation-link--drawer[data-active="true"]:active {';
const sidebarSelected = '.guard-shell-navigation-link--sidebar[data-active="true"] {';
const sidebarSelectedPressed = '.guard-shell-navigation-link--sidebar[data-active="true"]:active {';

assert(
  css.includes(bottomSelectedPressed) &&
    css.indexOf(bottomSelectedPressed) > css.indexOf(bottomSelected) &&
    css.includes(drawerSelectedPressed) &&
    css.indexOf(drawerSelectedPressed) > css.indexOf(drawerSelected) &&
    css.includes(sidebarSelectedPressed) &&
    css.indexOf(sidebarSelectedPressed) > css.indexOf(sidebarSelected),
  "Pressing the current section still shows feedback: the selected rule ties :active on specificity and would otherwise win",
);
assert(
  css.includes("max(1rem, env(safe-area-inset-left))"),
  "The left-anchored drawer and compact workspace clear the landscape notch",
);

const modalLayerSource = source("./guard-modal-layer.tsx");
const bulkDrawerSource = source("./queue-bulk-drawer-shell.tsx");

function withoutHoverMedia(styles: string): string {
  const opener = "@media (hover: hover) {";
  let kept = "";
  let index = 0;
  for (;;) {
    const start = styles.indexOf(opener, index);
    if (start === -1) {
      return kept + styles.slice(index);
    }
    kept += styles.slice(index, start);
    let depth = 1;
    index = start + opener.length;
    while (index < styles.length && depth > 0) {
      if (styles[index] === "{") depth += 1;
      else if (styles[index] === "}") depth -= 1;
      index += 1;
    }
  }
}

const landscapeSource = source("./shell-navigation-responsive.css");

assert(
  landscapeSource.includes("@media (hover: hover)") &&
    !withoutHoverMedia(landscapeSource).includes(":hover"),
  "A landscape phone uses the sidebar, so its hover rules need the same guard against a highlight that sticks after a tap",
);
assert(
  landscapeSource.includes(".guard-shell-navigation-link--sidebar:active") &&
    landscapeSource.includes(".guard-shell-sidebar__quick-actions > a:active"),
  "The landscape sidebar and its quick actions answer a press without relying on hover",
);

assert(
  modalLayerSource.includes("pb-[max(1rem,env(safe-area-inset-bottom))]") &&
    modalLayerSource.includes("pl-[max(1rem,env(safe-area-inset-left))]"),
  "Full-screen modal actions stay clear of the home indicator and landscape notch",
);
assert(
  modalLayerSource.includes("max-h-full overflow-y-auto"),
  "A tall modal scrolls between the insets instead of overflowing above the top one",
);
assert(
  source("./swarm/swarm.css").includes("max-height: min(100%, calc(100dvh - 32px))"),
  "The composer's own unlayered cap outranks the modal utility, so it has to respect the inset space too",
);
assert(
  bulkDrawerSource.includes("pt-[env(safe-area-inset-top)]") &&
    bulkDrawerSource.includes("pb-[env(safe-area-inset-bottom)]"),
  "The bulk decision sheet reserves both insets, so its first line clears the status bar",
);
assert(
  bulkDrawerSource.includes("max-h-full") &&
    bulkDrawerSource.includes("sm:max-h-[min(92dvh,100%)]"),
  "The sheet is capped to the space between the insets on touch layouts and keeps the desktop cap inside it",
);
assert(
  !bulkDrawerSource.includes("sm:p-4") &&
    bulkDrawerSource.includes("sm:pt-[max(1rem,env(safe-area-inset-top))]") &&
    bulkDrawerSource.includes("sm:pb-[max(1rem,env(safe-area-inset-bottom))]"),
  "The centered sheet keeps its safe-area padding: a plain sm:p-4 shorthand would replace every inset with 1rem",
);

function assertSplitStylesheet(path: string, expected: string[], prelude = ""): void {
  const imports = stylesheetImports(path);
  assert(
    imports.join(",") === expected.join(","),
    `${path} imports its partials in cascade order`,
  );
  const rules = source(path).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\s+/g, " ").trim();
  assert(
    rules
      === [prelude, ...imports.map((name) => `@import "./${name}";`)]
        .filter((line) => line !== "")
        .join(" "),
    `${path} holds imports only, so no rule escapes the size-limited partials`,
  );
  for (const name of imports) {
    const lines = source(`./${name}`).split("\n").filter((line) => line.trim() !== "");
    assert(
      lines.length <= 500,
      `${name} stays within the 500-line source guideline (${lines.length} non-blank lines)`,
    );
  }
}

assertSplitStylesheet("./shell-navigation.css", [
  "shell-navigation-mobile.css",
  "shell-navigation-drawer.css",
  "shell-navigation-responsive.css",
]);
assertSplitStylesheet(
  "./styles.css",
  ["styles-base.css", "styles-motion.css", "styles-evidence.css", "styles-surfaces.css"],
  '@import "tailwindcss";',
);

console.log("shell-navigation.test.tsx: all assertions passed");
