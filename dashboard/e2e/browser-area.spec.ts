import { expect, test, type Page } from "@playwright/test";

import {
  defaultSettingsPayload,
  emptyInventoryPayload,
  emptyPoliciesPayload,
  emptyReceiptsPayload,
  freeStateSnapshot,
} from "./fixture-states";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const DIGEST = "d".repeat(64);
const SHOP = "https://shop.example.test";
const BANK = "https://bank.example.test";
const DOCS = "https://docs.example.test";

const sessions = {
  sessions: [
    {
      session_digest: "session-one",
      harness: "claude-code",
      driver_identity_hash: DIGEST,
      profile_mode: "shared",
      shared_profile: true,
      current_origin: SHOP,
      debugging_ports: [],
      first_seen_unix: 1_795_000_000,
      last_seen_unix: 1_795_000_060,
    },
  ],
};
const grants = {
  grants: [
    { decision_id: 41, harness: "claude-code", target: "site", site: DOCS, category: null, driver_identity_hash: DIGEST, server_identity_hash: null, expires_at: "2026-11-29T13:00:00Z", remaining_seconds: 1500 },
  ],
};
const sites = {
  sites: [
    { decision_id: 41, harness: "claude-code", target: "site", decision: "allow", site: DOCS, site_group: null, category: null, verb: null, profile_mode: null, driver_identity_hash: DIGEST, expires_at: "2026-11-29T13:00:00Z" },
    { decision_id: 42, harness: "*", target: "deny-site", decision: "block", site: BANK, site_group: null, category: null, verb: null, profile_mode: null, driver_identity_hash: null, expires_at: null },
  ],
};
const drivers = {
  drivers: [
    { id: "browser.example-driver", name: "Example Driver", publisher_name: "Example Publisher", publisher_verified: true, trust_class: "first-party", profile_mode_default: "isolated", tool_count: 12, profile_digest: DIGEST },
  ],
};
const providers = {
  providers: [
    { id: "provider.exampleshield", name: "ExampleShield", summary: "Fixture origin reputation", verified: false, state: "connected", capabilities: [] },
  ],
};

const connections = {
  connections: [
    {
      driver: "browser.playwright-mcp", harness: "codex", harness_label: "Codex", settings_path: "/settings/example",
      action: "already_connected", connected: true,
      protocol_protection: { state: "on", reason: "Guard starts this driver's browser and checks every command sent to it." },
    },
  ],
};

const holds = {
  holds: [
    {
      request_id: "hold-1", harness: "codex", intent: "browser.navigation", held_at: "2026-12-14T08:00:00Z", outcome: "held", report: null,
      why: "This would send text from a page on https://crm.example.test to https://paste.example.test.",
    },
  ],
};

const routes = {
  state: "on",
  headline: "Browser protection is on.",
  running: true,
  routes: [
    {
      harness: "claude-code", harness_name: "Claude Code", driver: "browser.claude-browser-pane", driver_name: "Claude browser pane",
      state: "protected", reason: null, fix: null, last_answered_unix: 1_795_000_060, version: "9.9.9",
    },
    {
      harness: "codex", harness_name: "Codex", driver: "browser.playwright-mcp", driver_name: "Playwright MCP",
      state: "off", reason: "You turned Guard off in Codex.", fix: null, last_answered_unix: null, version: null,
    },
  ],
};

const live = {
  sessions: [
    {
      session: "live-one", harness: "claude-code", browser: "shared", state: "running", cause: null, site: null,
      read_sites: [DOCS, SHOP], act_sites: [SHOP],
      actions: [{ verb: "act", site: SHOP, at: 1_795_000_060 }, { verb: "open", site: SHOP, at: 1_795_000_000 }],
      asks: [{ verb: "pay", site: SHOP, at: "2026-11-18T12:00:00Z" }],
    },
    {
      session: "live-two", harness: "codex", browser: "isolated", state: "paused", cause: "ask-cap", site: SHOP,
      read_sites: [DOCS], act_sites: [], actions: [{ verb: "open", site: DOCS, at: 1_795_000_000 }], asks: [],
    },
  ],
};

type Posted = { path: string; body: Record<string, unknown> };

const passwords = {
  secrets: [
    {
      name: "shop-login", site: SHOP, placeholder: "{{guard:shop-login}}",
      added_at: 1_765_000_000, approved: false, sign_in: true,
    },
  ],
};

const signedIn = { sites: [{ site: "shop.example.test", kept_unix: 1_795_000_000, used_unix: 1_795_000_060 }] };

async function mount(page: Page, posted: Posted[]): Promise<void> {
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const request = route.request();
    let body: unknown = {};
    if (request.method() === "POST" && path.startsWith("/v1/browser/")) {
      const sent = request.postDataJSON() as Record<string, unknown>;
      posted.push({ path, body: sent });
      if (path === "/v1/browser/sites/block/preview") body = { site: sent.site, already_blocked: false, challenge: "proof-block" };
      else if (path === "/v1/browser/sites/forget/preview") body = { site: sent.site, nothing_remembered: false, rows: [{}], challenge: "proof-forget" };
      else if (path === "/v1/browser/grants/revoke/preview") body = { grant: { site: DOCS, target: "site" }, challenge: "proof-revoke" };
      else body = { applied: true };
    } else if (path === "/v1/browser/live") body = live;
    else if (path === "/v1/browser/sessions") body = sessions;
    else if (path === "/v1/browser/grants") body = grants;
    else if (path === "/v1/browser/sites") body = sites;
    else if (path === "/v1/browser/drivers") body = drivers;
    else if (path === "/v1/browser/routes") body = routes;
    else if (path === "/v1/browser/holds") body = holds;
    else if (path === "/v1/browser/secrets") body = passwords;
    else if (path === "/v1/browser/signed-in") body = signedIn;
    else if (path === "/v1/browser/drivers/connections") body = connections;
    else if (path === "/v1/integrations/providers") body = providers;
    else if (path.endsWith("/initialize")) body = { auth_token: "e2e-token" };
    else if (path.endsWith("/runtime")) body = freeStateSnapshot;
    else if (path.endsWith("/requests")) body = { items: [], next_cursor: null, total_pending_count: 0, total_count: 0, status: "pending" };
    else if (path.endsWith("/receipts")) body = emptyReceiptsPayload;
    else if (path.endsWith("/policy")) body = emptyPoliciesPayload;
    else if (path.endsWith("/settings")) body = defaultSettingsPayload;
    else if (path.endsWith("/inventory")) body = emptyInventoryPayload;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });
}

for (const width of [320, 390, 720, 800, 1024, 1440]) {
  test(`the Browser area shows sessions, sites and grants at width ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 1200 });
    await mount(page, []);
    await page.goto(`/extensions/browser?${DAEMON}`);

    await expect(page.getByRole("heading", { name: "Browser", exact: true })).toBeVisible();
    await expect(page.getByText("Protocol protection: on", { exact: true })).toBeVisible();
    const sessionsRegion = page.getByRole("region", { name: "Browser sessions" });
    await expect(sessionsRegion.getByText(`claude-code on ${SHOP}`)).toBeVisible();
    await expect(sessionsRegion.getByText("Your everyday profile")).toBeVisible();

    // One line says whether protection is on, and a tool that is off on purpose says so.
    const routesRegion = page.getByRole("region", { name: "Browsers your AI tools use" });
    await expect(routesRegion.getByText("Browser protection is on.", { exact: true })).toBeVisible();
    await expect(routesRegion.getByText("You turned Guard off in Codex.", { exact: true })).toBeVisible();

    const holdsRegion = page.getByRole("region", { name: "Held by Guard" });
    await expect(holdsRegion.getByText("https://paste.example.test", { exact: false })).toBeVisible();
    await expect(holdsRegion.getByRole("button", { name: "This was wrong" })).toBeVisible();

    const passwordsRegion = page.getByRole("region", { name: "Saved passwords" });
    await expect(passwordsRegion.getByText("shop-login", { exact: false }).first()).toBeVisible();

    const signedInRegion = page.getByRole("region", { name: "Signed-in sites" });
    await expect(signedInRegion.getByRole("button", { name: "Forget the sign-in for shop.example.test" })).toBeVisible();

    // The strip names each agent's browser, sites and steps, and keeps Stop in reach.
    const strip = page.getByRole("region", { name: "Live activity" });
    await expect(strip.getByText("Your own browser", { exact: true })).toBeVisible();
    await expect(strip.getByText("Clicked or typed")).toBeVisible();
    await expect(strip.getByRole("button", { name: "Stop claude-code" })).toBeVisible();
    await expect(strip.getByRole("button", { name: "Stop all" })).toBeVisible();

    const sitesRegion = page.getByRole("region", { name: "Sites" });
    await expect(sitesRegion.getByRole("button", { name: `Forget ${DOCS}` })).toBeVisible();
    await expect(sitesRegion.getByRole("button", { name: `Block ${SHOP}` })).toBeVisible();
    await expect(sitesRegion.getByRole("button", { name: `Forget ${BANK}` })).toBeVisible();

    const grantsRegion = page.getByRole("region", { name: "Live grants" });
    await expect(grantsRegion.getByText("25 min left", { exact: false })).toBeVisible();
    // Driver profiles and providers are set up in Settings > Browser, one link from this page.
    await expect(page.getByTestId("browser-settings-action")).toBeVisible();

    // Simple hides digests; Developer shows them, wrapped inside the page.
    await expect(page.getByText(DIGEST)).toHaveCount(0);
    await page.getByText("Developer", { exact: true }).click();
    await expect(page.getByText(DIGEST).first()).toBeVisible();

    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    if (process.env.BROWSER_SHOT_DIR) {
      await page.screenshot({ path: `${process.env.BROWSER_SHOT_DIR}/browser-area-${width}.png`, fullPage: true });
    }
  });
}

test("blocking a site previews it and applies only with the previewed proof", async ({ page }) => {
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);

  await page.getByRole("button", { name: `Block ${SHOP}` }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText(`Block ${SHOP} for every agent`);
  expect(posted).toEqual([{ path: "/v1/browser/sites/block/preview", body: { site: SHOP } }]);

  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("status").filter({ hasText: `${SHOP} is blocked for every agent.` })).toBeVisible();
  expect(posted[1]).toEqual({ path: "/v1/browser/sites/block", body: { site: SHOP, proof: "proof-block" } });
});

test("a kept sign-in is forgotten with the keyboard alone, and Keep gives the focus back", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);
  const region = page.getByRole("region", { name: "Signed-in sites" });
  const forget = region.getByRole("button", { name: "Forget the sign-in for shop.example.test", exact: true });
  const now = region.getByRole("button", { name: "Forget the sign-in for shop.example.test now" });

  await forget.focus();
  await page.keyboard.press("Enter");
  await expect(now).toBeFocused();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(forget).toBeFocused();
  expect(posted.filter((sent) => sent.path.startsWith("/v1/browser/signed-in"))).toEqual([]);

  await page.keyboard.press("Enter");
  await expect(now).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(region.getByRole("status")).toContainText("Forgot shop.example.test.");
  expect(posted).toContainEqual({ path: "/v1/browser/signed-in/forget", body: { site: "shop.example.test" } });
});

test("cancelling a revoke never applies it", async ({ page }) => {
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);

  await page.getByRole("button", { name: `Revoke grant on ${DOCS}` }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(posted.map((entry) => entry.path)).toEqual(["/v1/browser/grants/revoke/preview"]);
});

test("Stop ends the session at once", async ({ page }) => {
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);

  await page.getByRole("button", { name: "Stop claude-code" }).click();
  await expect(page.getByText("The session is stopped. It cannot use the browser again.", { exact: true })).toBeVisible();
  expect(posted).toEqual([{ path: "/v1/browser/live/control", body: { action: "stop", session: "live-one" } }]);
});

test("a refresh that hangs after Stop does not hold the other buttons", async ({ page }) => {
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);

  const stop = page.getByRole("button", { name: "Stop claude-code" });
  await expect(stop).toBeVisible();
  await page.route((url) => url.pathname === "/v1/browser/live", () => new Promise(() => undefined));
  await stop.click();
  await expect(page.getByText("The session is stopped. It cannot use the browser again.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop all" })).toBeEnabled();
});

test("Stop is in reach while the rest of the page still loads", async ({ page }) => {
  await mount(page, []);
  await page.route((url) => url.pathname.startsWith("/v1/browser/") && !url.pathname.startsWith("/v1/browser/live"), () => new Promise(() => undefined));
  await page.goto(`/extensions/browser?${DAEMON}`);

  await expect(page.getByRole("button", { name: "Stop claude-code" })).toBeEnabled();
  await expect(page.getByText("Loading browser protection")).toBeVisible();
});

test("blocking the site on the pause card continues the session only after the block is confirmed", async ({ page }) => {
  const posted: Posted[] = [];
  await mount(page, posted);
  await page.goto(`/extensions/browser?${DAEMON}`);

  const card = page.getByRole("group", { name: "codex is paused" });
  await expect(card).toContainText("asked for too many browser approvals");
  await expect(card.getByRole("button", { name: "Continue" })).toBeVisible();
  await expect(card.getByRole("button", { name: "Stop the session" })).toBeVisible();
  await card.getByRole("button", { name: `Block the site ${SHOP}` }).click();
  expect(posted.map((entry) => entry.path)).toEqual(["/v1/browser/sites/block/preview"]);

  await page.getByRole("alertdialog").getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("status").filter({ hasText: "The session can use the browser again." })).toBeVisible();
  expect(posted.slice(1)).toEqual([
    { path: "/v1/browser/sites/block", body: { site: SHOP, proof: "proof-block" } },
    { path: "/v1/browser/live/control", body: { action: "continue", session: "live-two" } },
  ]);
});
