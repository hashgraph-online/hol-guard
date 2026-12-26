import { readFileSync } from "node:fs";

import { expect, test, type Page } from "@playwright/test";

import { effective } from "./extension-control-fixtures";
import {
  defaultSettingsPayload,
  emptyInventoryPayload,
  emptyPoliciesPayload,
  emptyReceiptsPayload,
  freeStateSnapshot,
} from "./fixture-states";

const DAEMON = "guardDaemon=http://127.0.0.1:4781";

async function mountOfflineDashboard(page: Page, desktopEmbedded = false): Promise<string[]> {
  const requestedPaths: string[] = [];
  await page.route("**/v1/**", async (route) => {
    requestedPaths.push(new URL(route.request().url()).pathname);
    await route.abort();
  });
  await page.goto(`/?${DAEMON}${desktopEmbedded ? "&desktop_embed=1" : ""}`);
  await expect(page.getByTestId("service-recovery-panel")).toBeVisible();
  return requestedPaths;
}

const savedAnswer = {
  decisionId: "decision-1", choice: "always-allow", effectClass: "saved-answer-class",
  effectKey: "b".repeat(64), effectDigest: null, createdAt: "2026-01-01T00:00:00Z",
};

const cigarStatus = JSON.parse(readFileSync(
  new URL("../src/context-assistance/fixtures/intent-state.json", import.meta.url), "utf8",
)).native_test.ready_observation;

/** A Guard with one saved effect answer, unreachable for as long as `away` says so. */
async function routeGuard(page: Page, away: () => boolean): Promise<void> {
  const answers: [string, unknown][] = [
    ["/initialize", { auth_token: "e2e-recovery-token" }],
    ["/runtime", freeStateSnapshot],
    ["/requests", { items: [], next_cursor: null, total_pending_count: 0, total_count: 0, status: "pending" }],
    ["/receipts", emptyReceiptsPayload],
    ["/policy", emptyPoliciesPayload],
    ["/settings", defaultSettingsPayload],
    ["/inventory", emptyInventoryPayload],
    ["/effects/reviews", { reviews: [] }],
    ["/effects/decisions", { decisions: [savedAnswer] }],
  ];
  let cigarReads = 0;
  await page.route("**/v1/**", async (route) => {
    if (away()) return route.abort();
    const { pathname } = new URL(route.request().url());
    if (pathname.endsWith("/context-assistance")) {
      // The first read after the outage still fails, as it can while Guard starts.
      cigarReads += 1;
      if (cigarReads === 1) return route.fulfill({ status: 503, contentType: "application/json", body: "{}" });
      return route.fulfill({ contentType: "application/json", body: JSON.stringify(cigarStatus) });
    }
    if (pathname.endsWith("/cloud-review")) return route.fulfill({ status: 404, contentType: "application/json", body: "{}" });
    const body = answers.find(([ending]) => pathname.endsWith(ending))?.[1] ?? {};
    return route.fulfill({ contentType: "application/json", body: JSON.stringify(body) });
  });
}

test("browser-only recovery shows local steps without a dead-service restart action", async ({ page }) => {
  await page.addInitScript(() => {
    delete (window as unknown as { __HOL_GUARD_RECOVERY__?: unknown }).__HOL_GUARD_RECOVERY__;
    delete (window as unknown as { __HOL_GUARD_RECOVERY_BRIDGE__?: unknown }).__HOL_GUARD_RECOVERY_BRIDGE__;
  });
  const requestedPaths = await mountOfflineDashboard(page);

  const buttons = page.getByTestId("service-recovery-panel").getByRole("button");
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  await expect(buttons).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Try again", exact: true })).toHaveCount(0);

  // The page retries by itself; only repeated failures bring up the steps.
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByTestId("service-recovery-instructions")).toBeVisible();
  await expect(page.getByTestId("service-recovery-command")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open recovery", exact: true })).toHaveCount(0);

  await expect(buttons).toHaveCount(0);
  expect(requestedPaths.every((pathname) => !pathname.includes("recovery"))).toBe(true);
});

test("desktop_embed is only a display hint and cannot create a native recovery capability", async ({ page }) => {
  await page.addInitScript(() => {
    delete (window as unknown as { __HOL_GUARD_RECOVERY__?: unknown }).__HOL_GUARD_RECOVERY__;
    delete (window as unknown as { __HOL_GUARD_RECOVERY_BRIDGE__?: unknown }).__HOL_GUARD_RECOVERY_BRIDGE__;
  });
  await mountOfflineDashboard(page, true);

  await expect(page.getByTestId("service-recovery-instructions")).toBeVisible({ timeout: 25_000 });
  await expect(page.getByRole("button", { name: "Open recovery", exact: true })).toHaveCount(0);
});

test("host-injected native capability performs one visible handoff and does not claim restart", async ({ page }) => {
  let handoffPath = "";
  await page.route("**/__hol_guard_recovery__", async (route) => {
    handoffPath = new URL(route.request().url()).pathname;
    await route.abort();
  });
  await page.addInitScript(() => {
    const openRecovery = () => {
      const target = new URL("/__hol_guard_recovery__", window.location.origin);
      window.location.assign(target.toString());
    };
    Object.defineProperty(window, "__HOL_GUARD_RECOVERY_BRIDGE__", {
      configurable: false,
      enumerable: false,
      value: Object.freeze({
        schema: "hol-guard-dashboard-recovery.v1",
        protocol: "hol-guard-recovery.v1",
        capabilities: Object.freeze(["open_recovery"]),
        installMode: "desktop-bundled",
        openRecovery,
      }),
      writable: false,
    });
  });
  const requestedPaths = await mountOfflineDashboard(page, true);

  const openRecovery = page.getByRole("button", { name: "Open recovery", exact: true });
  await expect(openRecovery).toBeVisible({ timeout: 25_000 });
  await expect(page.getByText("Confirm Restart Guard there; this tab did not restart the service.")).toHaveCount(0);
  await openRecovery.click();
  await expect.poll(() => handoffPath).toBe("/__hol_guard_recovery__");
  expect(requestedPaths.every((pathname) => !pathname.includes("recovery"))).toBe(true);
});

for (const [name, path] of [["Protect", "/protect"], ["Rules", "/policy"], ["App details", "/apps/codex"]]) {
  test(`${name} says that Guard is away instead of showing an empty page`, async ({ page }) => {
    await page.route("**/v1/**", (route) => route.abort());
    await page.goto(`${path}?${DAEMON}`);
    await expect(page.getByTestId("service-recovery-panel")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  });
}

/** Pages that keep their content during an outage, under one notice from the shell. */
test("Inbox never presents a browser network error as something Guard said", async ({ page }) => {
  await page.route("**/v1/**", (route) => route.abort());
  await page.goto(`/inbox?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByText(/Guard reported|Failed to fetch/)).toHaveCount(0);
});

const PAGES_UNDER_THE_NOTICE = [
  ["Settings", "/settings"],
  ["Evidence", "/evidence"],
  ["Extensions", "/extensions"],
  ["Repair protection", "/protection/repair"],
  ["CIGAR", "/cigar"],
  ["Vault", "/vault"],
  ["About", "/about"],
  ["Releases", "/releases"],
  ["Swarm", "/swarm"],
  ["Browser protection", "/extensions/browser"],
  ["Providers", "/extensions/integrations"],
] as const;

for (const [name, path] of PAGES_UNDER_THE_NOTICE) {
  test(`${name} opened during an outage says so once and asks for nothing`, async ({ page }) => {
    await page.route("**/v1/**", (route) => route.abort());
    await page.goto(`${path}?${DAEMON}`);
    const notice = page.getByTestId("guard-away-notice");
    await expect(notice.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
    await expect(notice.getByRole("button")).toHaveCount(0);
    await expect(page.getByTestId("service-recovery-panel")).toHaveCount(1);

    // Later, with the restart steps shown, there is still one card and nothing to press.
    await expect(notice.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
    await expect(page.getByTestId("service-recovery-panel")).toHaveCount(1);
    await expect(notice.getByRole("button")).toHaveCount(0);
    await expect(page.getByText(/Failed to fetch|Settings are unavailable|Reconnect$|did not answer|not running|could not reach the release archive/)).toHaveCount(0);
  });
}

test("Settings keeps an unsaved edit through an outage and clears the notice by itself", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  await routeGuard(page, () => away);
  await page.goto(`/settings?${DAEMON}`);
  const search = page.getByPlaceholder(/search/i).first();
  await search.fill("password", { timeout: 20_000 });

  away = true;
  const notice = page.getByTestId("guard-away-notice");
  await expect(notice).toBeVisible({ timeout: 45_000 });
  await expect(notice.getByText("Anything shown below is from before the connection was lost.")).toBeVisible();
  await expect(search).toHaveValue("password");

  away = false;
  await expect(notice).toHaveCount(0, { timeout: 35_000 });
  await expect(search).toHaveValue("password");
});

test("Settings opened during an outage loads by itself once Guard is back", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  await routeGuard(page, () => away);
  await page.goto(`/settings?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  away = false;
  await expect(page.getByTestId("guard-away-notice")).toHaveCount(0, { timeout: 35_000 });
  await expect(page.getByPlaceholder(/search/i).first()).toBeVisible({ timeout: 5_000 });
});

test("Settings keeps what was just saved when an older read answers late", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  let holdReads = false;
  let releaseRead: (() => void) | null = null;
  const stored = { ...defaultSettingsPayload, settings: { ...defaultSettingsPayload.settings, presentation_mode: "everyday" } };
  await routeGuard(page, () => away);
  await page.route(/\/v1\/settings(?:\?|$)/, async (route) => {
    if (away) return route.abort();
    if (route.request().method() !== "GET") {
      const change = route.request().postDataJSON() as { settings?: object };
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({ ...stored, settings: { ...stored.settings, ...(change.settings ?? change) } }),
      });
    }
    // The answer is what was stored when the read began, however late it arrives.
    if (holdReads) await new Promise<void>((resolve) => { releaseRead = resolve; });
    return route.fulfill({ contentType: "application/json", body: JSON.stringify(stored) });
  });
  await page.goto(`/settings?${DAEMON}`);
  const mode = page.getByLabel("Presentation mode");
  await expect(mode).toHaveValue("everyday", { timeout: 20_000 });

  away = true;
  await expect(page.getByTestId("guard-away-notice")).toBeVisible({ timeout: 45_000 });
  holdReads = true;
  away = false;
  await expect.poll(() => releaseRead !== null, { timeout: 35_000 }).toBe(true);
  await mode.selectOption("technical");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("Settings saved", { exact: true })).toBeVisible();
  releaseRead?.();
  await page.waitForTimeout(1_000);
  await expect(mode).toHaveValue("technical");
});

test("Releases reads the archive by itself once Guard is back", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  let readsAfterReturn = 0;
  await routeGuard(page, () => away);
  await page.route("**/v1/releases**", async (route) => {
    if (away) return route.abort();
    readsAfterReturn += 1;
    return route.fulfill({ status: 503, contentType: "application/json", body: "{}" });
  });
  await page.goto(`/releases?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
  away = false;
  await expect(page.getByTestId("guard-away-notice")).toHaveCount(0, { timeout: 35_000 });
  await expect.poll(() => readsAfterReturn).toBeGreaterThan(0);
  // Guard is back, so a failure is the archive's own and can be retried by hand.
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
});

test("Releases does not wait for a read that hung while Guard was away", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  let readsAfterReturn = 0;
  await routeGuard(page, () => away);
  await page.route("**/v1/releases**", async (route) => {
    // Never answered: Guard took the connection and froze.
    if (away) return;
    readsAfterReturn += 1;
    return route.fulfill({ status: 503, contentType: "application/json", body: "{}" });
  });
  await page.goto(`/releases?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  away = false;
  await expect(page.getByTestId("guard-away-notice")).toHaveCount(0, { timeout: 35_000 });
  await expect.poll(() => readsAfterReturn).toBeGreaterThan(0);
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
});

test("Vault loads by itself once Guard is back", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  await routeGuard(page, () => away);
  await page.route("**/v1/vault/references", (route) => (away ? route.abort() : route.fulfill({
    contentType: "application/json",
    body: JSON.stringify({ references: [], backend: "macos-keychain", backend_available: true }),
  })));
  await page.goto(`/vault?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByRole("alert")).toHaveCount(0);
  away = false;
  await expect(page.getByTestId("guard-away-notice")).toHaveCount(0, { timeout: 35_000 });
  await expect(page.getByLabel("Vault setup").getByText(/ready$/)).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("Repair protection makes no claim about protection while Guard is away", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  let health = "protected";
  await routeGuard(page, () => away);
  await page.route(/\/v1\/extension-controls\/effective/, async (route) => {
    if (away) return route.abort();
    return route.fulfill({
      contentType: "application/json",
      body: JSON.stringify({ ...effective(), health }),
    });
  });
  await page.goto(`/protection/repair?${DAEMON}`);
  const claim = page.getByRole("heading", { name: "Trusted settings are protected" });
  await expect(claim).toBeVisible({ timeout: 20_000 });

  away = true;
  await expect(page.getByTestId("guard-away-notice")).toBeVisible({ timeout: 45_000 });
  await expect(claim).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Back to Home" })).toHaveCount(0);

  // What is shown afterwards is a new answer, not the one from before the outage.
  health = "tampered";
  away = false;
  await expect(page.getByRole("heading", { name: "Trusted protection needs repair" })).toBeVisible({ timeout: 40_000 });
  await expect(claim).toHaveCount(0);
});

test("Home clears every load error by itself once Guard is back", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  await routeGuard(page, () => away);
  await page.goto(`/?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });

  away = false;
  await expect(page.getByTestId("service-recovery-panel")).toHaveCount(0, { timeout: 35_000 });
  // Well before the panels' own next try, which can be 10 seconds away.
  await expect(page.getByText("saved-answer-class")).toBeVisible({ timeout: 5_000 });
  await expect(page.getByText(/Failed to fetch|could not be loaded/)).toHaveCount(0);
  const cigar = page.getByRole("region", { name: "CIGAR overview" });
  await expect(cigar.getByRole("status")).toHaveText("Ready", { timeout: 20_000 });
  await expect(cigar.getByText("CIGAR status unavailable")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
});

test("Rules heals by itself when only its own list keeps failing", async ({ page }) => {
  test.setTimeout(60_000);
  await routeGuard(page, () => false);
  let reads = 0;
  await page.route(/\/v1\/policy(\?|$)/, async (route) => {
    reads += 1;
    if (reads <= 3) return route.fulfill({ status: 500, contentType: "application/json", body: "{}" });
    return route.fulfill({ contentType: "application/json", body: JSON.stringify({ items: [] }) });
  });
  await page.goto(`/policy?${DAEMON}`);
  await expect(page.getByText(/Request failed with 500/).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/Request failed with 500/)).toHaveCount(0, { timeout: 15_000 });
  expect(reads).toBe(4);
});

test("the warning that CIGAR may still be on outlives an outage", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  await routeGuard(page, () => away);
  await page.route("**/v1/context-assistance/stop", (route) => route.fulfill({ status: 503, contentType: "application/json", body: "{}" }));
  await page.goto(`/?${DAEMON}`);
  const warning = page.getByText("Guard could not confirm that CIGAR is off.");
  await page.getByRole("button", { name: "Turn off CIGAR" }).click({ timeout: 20_000 });
  await expect(warning).toBeVisible();

  away = true;
  await expect(page.getByTestId("service-recovery-panel")).toBeVisible({ timeout: 45_000 });
  await expect(warning).toHaveCount(0);
  away = false;
  await expect(page.getByTestId("service-recovery-panel")).toHaveCount(0, { timeout: 35_000 });
  await expect(warning).toBeVisible({ timeout: 15_000 });
});

test("a Guard that takes requests and never answers is noticed like one that is gone", async ({ page }) => {
  test.setTimeout(90_000);
  let hung = false;
  await routeGuard(page, () => false);
  await page.route("**/v1/**", async (route) => {
    // Neither answered nor refused, as with a frozen process.
    if (!hung) await route.fallback();
  });
  await page.goto(`/settings?${DAEMON}`);
  await expect(page.getByPlaceholder(/search/i).first()).toBeVisible({ timeout: 20_000 });
  hung = true;
  await expect(page.getByTestId("guard-away-notice")).toBeVisible({ timeout: 50_000 });
  hung = false;
  await expect(page.getByTestId("guard-away-notice")).toHaveCount(0, { timeout: 45_000 });
});

test("Repair protection keeps an open approval through an outage, cannot send it, and checks until it knows", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  let failuresAfterReturn = 2;
  let returned = false;
  await routeGuard(page, () => away);
  await page.route(/\/v1\/settings/, (route) => (away ? route.abort() : route.fulfill({
    contentType: "application/json",
    body: JSON.stringify({
      ...defaultSettingsPayload,
      settings: {
        ...defaultSettingsPayload.settings,
        approval_gate: {
          enabled: true, configured: true, fail_closed: false, cooldown_seconds: 0, totp_enabled: false,
          strict_all_actions: false, password_method: "password", locked_until: null, cooldown_expires_at: null,
          grant_expires_at: null,
        },
      },
    }),
  })));
  await page.route(/\/v1\/extension-controls\/effective/, (route) => {
    if (away) return route.abort();
    if (returned && failuresAfterReturn > 0) {
      failuresAfterReturn -= 1;
      return route.fulfill({ status: 503, contentType: "application/json", body: "{}" });
    }
    return route.fulfill({ contentType: "application/json", body: JSON.stringify({ ...effective(), health: "tampered" }) });
  });
  await page.goto(`/protection/repair?${DAEMON}`);
  await page.getByRole("button", { name: "Repair protection" }).click({ timeout: 20_000 });
  const dialog = page.getByRole("dialog");
  const password = dialog.getByLabel(/password/i).first();
  const send = dialog.getByRole("button", { name: "Repair protection" });
  await password.fill("typed-before-outage");
  await expect(send).toBeEnabled();

  away = true;
  await expect(dialog.getByText("Guard is not answering.", { exact: false })).toBeVisible({ timeout: 45_000 });
  await expect(send).toBeDisabled();

  returned = true;
  away = false;
  await expect(send).toBeEnabled({ timeout: 45_000 });
  await expect(password).toHaveValue("typed-before-outage");
  expect(failuresAfterReturn).toBe(0);
});
