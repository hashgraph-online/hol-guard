import { readFileSync } from "node:fs";

import { expect, test, type Page } from "@playwright/test";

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

  const tryNow = page.getByRole("button", { name: "Try now", exact: true });
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  await expect(tryNow).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Try again", exact: true })).toHaveCount(0);

  // The page retries by itself; only repeated failures bring up the steps.
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });
  await expect(page.getByText("A browser tab cannot restart Guard through a service that is not responding.")).toBeVisible();
  await expect(page.getByTestId("service-recovery-instructions")).toBeVisible();
  await expect(page.getByTestId("service-recovery-command")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open recovery", exact: true })).toHaveCount(0);

  await tryNow.click();
  await expect(page.getByTestId("service-recovery-panel")).toBeVisible();
  expect(requestedPaths.every((pathname) => !pathname.includes("recovery"))).toBe(true);
});

test("desktop_embed is only a display hint and cannot create a native recovery capability", async ({ page }) => {
  await page.addInitScript(() => {
    delete (window as unknown as { __HOL_GUARD_RECOVERY__?: unknown }).__HOL_GUARD_RECOVERY__;
    delete (window as unknown as { __HOL_GUARD_RECOVERY_BRIDGE__?: unknown }).__HOL_GUARD_RECOVERY_BRIDGE__;
  });
  await mountOfflineDashboard(page, true);

  await page.getByTestId("service-recovery-steps-toggle").click();
  await expect(page.getByTestId("service-recovery-instructions")).toBeVisible();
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

test("Home clears every load error by itself once Guard is back", async ({ page }) => {
  test.setTimeout(90_000);
  let away = true;
  await routeGuard(page, () => away);
  await page.goto(`/?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });

  away = false;
  await expect(page.getByTestId("service-recovery-panel")).toHaveCount(0, { timeout: 35_000 });
  // Well before the panels' own next try, which can be 30 seconds away.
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
