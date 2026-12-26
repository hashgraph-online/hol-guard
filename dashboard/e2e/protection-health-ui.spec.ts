import { expect, test, type Page } from "@playwright/test";

import {
  defaultSettingsPayload,
  emptyInventoryPayload,
  emptyPoliciesPayload,
  emptyReceiptsPayload,
  freeStateSnapshot,
} from "./fixture-states";
import { PROTECTION_CHECK_IDS } from "../src/protection-health";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
type ProtectionState = "protected" | "partial" | "degraded";

const provingChecks = PROTECTION_CHECK_IDS.map((checkId) => ({
  check_id: checkId,
  status: checkId === "daemon" ? "pass" : "unknown",
  reason_code: checkId === "daemon" ? "daemon_healthy" : "proof_unavailable",
}));

const failedChecks = PROTECTION_CHECK_IDS.map((checkId) => ({
  check_id: checkId,
  status: checkId === "harness_hooks" ? "fail" : "pass",
  reason_code: checkId === "harness_hooks" ? "hooks_verification_failed" : `${checkId}_verified`,
}));

const untrustedApp = {
  harness: "codex",
  state: "protected",
  label: "Untrusted protected label",
  detail: "Untrusted detail",
  evidence_gap: false,
  reason_codes: ["untrusted"],
  checks: provingChecks,
};

const provingSnapshot = {
  ...freeStateSnapshot,
  headline_state: "degraded",
  headline_label: "Degraded",
  headline_detail: "One or more required protection checks failed or remain unproven.",
  managed_installs: [{
    harness: "codex",
    active: true,
    workspace: null,
    manifest: {},
    updated_at: "2026-07-19T12:00:00+00:00",
  }],
  protection_health: {
    schema_version: "guard.protection-health.v1",
    state: "protected",
    label: "Untrusted protected label",
    detail: "Untrusted detail",
    evidence_gap: false,
    reason_codes: ["untrusted"],
    checks: provingChecks,
    apps: [untrustedApp],
  },
};

function snapshotForState(state: ProtectionState) {
  if (state === "degraded") {
    const app = {
      ...untrustedApp,
      state: "degraded",
      label: "Untrusted degraded label",
      checks: failedChecks,
      reason_codes: failedChecks.map((check) => check.reason_code),
    };
    return {
      ...provingSnapshot,
      protection_health: {
        ...provingSnapshot.protection_health,
        state: "degraded",
        label: "Untrusted degraded label",
        checks: failedChecks,
        reason_codes: failedChecks.map((check) => check.reason_code),
        apps: [app],
      },
    };
  }
  const checks = PROTECTION_CHECK_IDS.map((checkId) => ({
    check_id: checkId,
    status: state === "partial" && checkId === "decision_stream" ? "unknown" : "pass",
    reason_code: `${checkId}_${state}`,
  }));
  const app = {
    ...untrustedApp,
    state: "degraded",
    label: "Untrusted degraded label",
    checks,
    reason_codes: checks.map((check) => check.reason_code),
  };
  return {
    ...provingSnapshot,
    protection_health: {
      ...provingSnapshot.protection_health,
      state: "degraded",
      label: "Untrusted degraded label",
      checks,
      reason_codes: checks.map((check) => check.reason_code),
      apps: [app],
    },
  };
}

/** Guard always reports its approval gate; a page never treats a missing one as off. */
function settingsWithGate(enabled: boolean) {
  return {
    ...defaultSettingsPayload,
    settings: { ...defaultSettingsPayload.settings, approval_gate: { enabled, configured: enabled } },
  };
}

async function mountProtectionFixture(
  page: Page,
  snapshot: ReturnType<typeof snapshotForState> | typeof provingSnapshot = provingSnapshot,
): Promise<void> {
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    let body: unknown = {};
    if (path.includes("/initialize")) body = { auth_token: "e2e-protection-token" };
    else if (path.endsWith("/runtime")) body = snapshot;
    else if (path.endsWith("/receipts")) body = emptyReceiptsPayload;
    else if (path.endsWith("/policy")) body = emptyPoliciesPayload;
    else if (path.endsWith("/settings")) body = settingsWithGate(false);
    else if (path.endsWith("/inventory")) body = emptyInventoryPayload;
    else if (path.endsWith("/daemon/repair")) {
      body = { repaired: true, cleared: ["locator", "daemon_state"] };
    } else if (/\/harnesses\/[^/]+\/repair$/.test(path)) {
      body = {
        harness: "codex",
        action: "repair",
        dry_run: false,
        steps: [],
        managed_install: provingSnapshot.managed_installs[0],
      };
    } else if (path.endsWith("/protection/repair")) {
      body = {
        repaired: true,
        repair_scope: "local_integrity",
        check_ids: ["policy_engine", "rule_packs", "tamper_checks"],
        message: "Integrity protection restored.",
      };
    }
    else if (path.endsWith("/command-activity/events")) {
      await route.fulfill({ status: 200, contentType: "text/event-stream", body: "" });
      return;
    } else if (path.endsWith("/command-activity/analytics")) {
      body = {
        schema_version: "guard.command-activity-api.v1",
        window: { from: "2026-07-19", through: "2026-07-19", days: 1 },
        scope: { dimension: null, dimension_value: null },
        commands_checked: 0,
        trend: [],
        dimensions: {},
        dimension_breakdowns_scope: "global",
        feedback: [],
        health: { status: "healthy", dropped_events: 0, persistence_errors: 0, last_error_class: null, last_error_at: null },
      };
    } else if (path.endsWith("/command-extensions")) {
      body = { schema_version: 2, source: "built-in", items: [], next_cursor: null };
    } else if (path.endsWith("/command-activity")) {
      body = { schema_version: "guard.command-activity-api.v1", items: [], next_cursor: null };
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });
}

for (const width of [390, 1440]) {
  test(`cloud TLS failure preserves usable actions at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 1000 });
    await mountProtectionFixture(page, { ...snapshotForState("protected"), cloud_state: "local_only" });
    await page.route("**/v1/cloud/connect", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ connect_required: true, connect_flow: {
          state: "failed", detail: "<urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1010)>",
          connect_url: "http://localhost:3017/connect", authorize_url: null,
        } }),
      });
    });
    await page.goto(`/protect?${DAEMON}`);
    const hero = page.getByRole("region", { name: "Protection status" });
    await hero.getByRole("button", { name: "Connect this machine" }).click();
    await expect(hero.getByText(/Guard could not verify the secure connection/)).toBeVisible();
    await expect(hero.getByText(/CERTIFICATE_VERIFY_FAILED/)).toHaveCount(0);
    await expect(hero.getByRole("button", { name: "Retry connection" })).toBeVisible();
    const home = hero.getByRole("button", { name: "Open Home" });
    await expect(home).toBeVisible();
    const box = await home.boundingBox();
    expect(box?.height).toBeLessThan(65);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.screenshot({ path: testInfo.outputPath(`cloud-tls-${width}.png`), fullPage: true });
  });
}

test("startup proving snapshot shows checking instead of degraded", async ({ page }, testInfo) => {
  await mountProtectionFixture(page, provingSnapshot);
  await page.goto(`/?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Checking protection" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Protection is degraded" })).toHaveCount(0);
  await expect(page.getByText("Untrusted protected label")).toHaveCount(0);

  await page.goto(`/protect?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Checking app protection" })).toBeVisible();
  await expect(page.getByLabel("Protection status").getByText("Checking", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Protection status").getByText("Degraded", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Your apps are covered")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Repair protection" })).toHaveCount(0);

  await page.goto(`/apps/codex?tab=settings&${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Checking Codex protection" })).toBeVisible();
  await expect(page.getByText("Codex protection is degraded")).toHaveCount(0);
  await expect(page.getByText("Codex is protected")).toHaveCount(0);

  await page.getByRole("navigation", { name: "Breadcrumb" }).getByRole("button", { name: "Apps" }).click();
  await page.waitForURL(/\/protect/);
  await expect(page.getByRole("heading", { name: "Checking app protection" })).toBeVisible();

  await page.screenshot({ path: testInfo.outputPath("protection-health-checking.png"), fullPage: true });
});

test("failed protection checks still render as degraded", async ({ page }, testInfo) => {
  await mountProtectionFixture(page, snapshotForState("degraded"));
  await page.goto(`/?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Protection is degraded" })).toBeVisible();

  await page.goto(`/protect?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "App protection is degraded" })).toBeVisible();
  await expect(page.getByLabel("Protection status").getByText("Degraded", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Guard is repairing itself" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Repair protection" })).toHaveCount(0);

  await page.goto(`/apps/codex?tab=settings&${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Codex protection is degraded" })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("protection-health-desktop.png"), fullPage: true });
});

test("degraded protection copy remains visible on mobile", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mountProtectionFixture(page, snapshotForState("degraded"));
  await page.goto(`/protect?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "App protection is degraded" })).toBeVisible();
  await expect(page.getByLabel("Protection status").getByText("Degraded", { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("protection-health-mobile.png"), fullPage: true });
});

test("failed protection checks repair themselves without leaving Protect", async ({ page }) => {
  const snapshot = snapshotForState("partial");
  snapshot.protection_health.checks = snapshot.protection_health.checks.map((check) =>
    check.check_id === "rule_packs" ? { ...check, status: "fail" as const } : check
  );
  await mountProtectionFixture(page, snapshot);
  const repairs: string[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/protection/repair")) repairs.push(request.method());
  });
  await page.goto(`/protect?${DAEMON}`);

  await expect(page.getByRole("heading", { name: "Guard is repairing itself" })).toBeVisible();
  await expect(page.locator("#protection-recovery").getByRole("button")).toHaveCount(0);
  await expect.poll(() => repairs.length).toBeGreaterThan(0);
  await expect(page).toHaveURL(/\/protect/);
  await expect(page.getByRole("heading", { name: "App protection is degraded" })).toBeVisible();
  await expect(page.getByText("Command evidence still needs repair.")).toBeVisible();
  await page.getByRole("button", { name: "View repair details" }).click();
  await expect(page.getByText("Guard attempts evidence-store recovery during repair.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open diagnostics" })).toHaveCount(0);
  await expect(page.locator("#protection-recovery").getByRole("link", { name: /settings/i })).toHaveCount(0);
});

function failedRulePacks() {
  const snapshot = snapshotForState("partial");
  snapshot.protection_health.checks = snapshot.protection_health.checks.map((check) =>
    check.check_id === "rule_packs" ? { ...check, status: "fail" as const } : check
  );
  return snapshot;
}

test("an approval gate keeps repairs waiting for the person", async ({ page }) => {
  await mountProtectionFixture(page, failedRulePacks());
  await page.route("**/v1/settings", (route) => route.fulfill({ json: settingsWithGate(true) }));
  const repairs: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("repair") && request.method() === "POST") repairs.push(request.url());
  });
  await page.goto(`/protect?${DAEMON}`);

  await expect(page.locator("#protection-recovery").getByRole("button", { name: /repair/i }).first()).toBeVisible();
  await page.waitForTimeout(3000);
  expect(repairs).toEqual([]);
});

test("two open pages start one automatic repair", async ({ context, page }) => {
  const second = await context.newPage();
  const repairs: string[] = [];
  for (const tab of [page, second]) {
    await mountProtectionFixture(tab, failedRulePacks());
    tab.on("request", (request) => {
      if (request.url().endsWith("/protection/repair")) repairs.push(request.method());
    });
  }
  await Promise.all([page, second].map((tab) => tab.goto(`/protect?${DAEMON}`)));

  await expect.poll(() => repairs.length).toBeGreaterThan(0);
  await page.waitForTimeout(3000);
  expect(repairs).toEqual(["POST"]);
  for (const tab of [page, second]) {
    await expect(tab.getByRole("heading", { name: "Guard is repairing itself" })).toHaveCount(0);
  }
});

test("a repair that restores protection still says what it left unfinished", async ({ page }) => {
  await mountProtectionFixture(page, failedRulePacks());
  let restored = false;
  await page.route("**/v1/runtime*", (route) => route.fulfill({
    json: restored ? snapshotForState("protected") : failedRulePacks(),
  }));
  await page.route("**/v1/protection/repair", (route) => {
    restored = true;
    return route.fulfill({
      status: 409,
      json: {
        error: "protection_repair_incomplete",
        message: "Some checks are not finished.",
        check_reasons: { policy_engine: "policy_engine_unavailable" },
      },
    });
  });
  let finishFullRepair = () => {};
  const fullRepairHeld = new Promise<void>((resolve) => { finishFullRepair = resolve; });
  await page.route("**/v1/repair", async (route) => {
    await fullRepairHeld;
    await route.fulfill({
      json: {
        schema: "guard.repair.v1", dry_run: false, status: "partial", summary: "Partly repaired.",
        steps: [{ step: "hooks", title: "App hooks", status: "error", summary: "Not repaired." }],
      },
    });
  });
  const fullRepair = page.waitForRequest("**/v1/repair");
  await page.goto(`/protect?${DAEMON}`);
  await fullRepair;
  await expect(page.getByRole("heading", { name: "Guard is repairing itself" })).toHaveCount(0);
  finishFullRepair();

  await expect(page.locator("#protection-recovery")).toContainText("Not finished: App hooks.");
  await expect(page.locator("#protection-recovery").getByRole("button")).toHaveCount(0);
});

test("a full repair that fails still clears outdated approval links", async ({ page }) => {
  await mountProtectionFixture(page, snapshotForState("protected"));
  await page.route("**/v1/repair", (route) => route.fulfill({ status: 500, json: { error: "repair_failed", message: "The full repair stopped early." } }));
  const cleanup = page.waitForRequest("**/v1/daemon/repair");
  await page.goto(`/settings?${DAEMON}&section=maintenance`);
  await page.getByRole("button", { name: "Repair Guard", exact: true }).click();
  await cleanup;
  await expect(page.getByText("The full repair stopped early.")).toBeVisible();
});

test("a full repair that Guard refuses leaves approval links alone", async ({ page }) => {
  await mountProtectionFixture(page, snapshotForState("protected"));
  await page.route("**/v1/repair", (route) => route.fulfill({ status: 403, json: { error: "approval_required", message: "Guard needs your approval." } }));
  let cleanups = 0;
  page.on("request", (request) => {
    if (request.url().endsWith("/daemon/repair")) cleanups += 1;
  });
  await page.goto(`/settings?${DAEMON}&section=maintenance`);
  await page.getByRole("button", { name: "Repair Guard", exact: true }).click();
  await expect(page.getByText("Guard needs your approval.")).toBeVisible();
  expect(cleanups).toBe(0);
});

test("two open pages that lost the queue start one repair", async ({ context, page }) => {
  const second = await context.newPage();
  const repairs: string[] = [];
  const reads = new Map<Page, number>();
  for (const tab of [page, second]) {
    await mountProtectionFixture(tab);
    await tab.route("**/v1/runtime*", (route) => {
      reads.set(tab, (reads.get(tab) ?? 0) + 1);
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    });
    tab.on("request", (request) => {
      if (request.url().endsWith("/daemon/repair")) repairs.push(request.method());
    });
  }
  await Promise.all([page, second].map((tab) => tab.goto(`/inbox?${DAEMON}`)));

  await expect.poll(() => repairs.length, { timeout: 25_000 }).toBeGreaterThan(0);
  const readsBefore = [page, second].map((tab) => reads.get(tab) ?? 0);
  // Both pages keep trying to reconnect, and neither repairs a second time.
  await expect.poll(
    () => [page, second].every((tab, index) => (reads.get(tab) ?? 0) > readsBefore[index] + 1),
    { timeout: 25_000 },
  ).toBe(true);
  expect(repairs).toEqual(["POST"]);
});

for (const expected of [
  { state: "protected", heading: "All clear", badge: "Protected" },
  { state: "partial", heading: "Protection is partial", badge: "Partially protected" },
] as const) {
  test(`Home derives ${expected.state} from checks instead of server copy`, async ({ page }, testInfo) => {
    await mountProtectionFixture(page, snapshotForState(expected.state));
    await page.goto(`/?${DAEMON}`);
    await expect(page.getByRole("heading", { name: expected.heading })).toBeVisible();
    await expect(page.getByText(expected.badge, { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Untrusted degraded label")).toHaveCount(0);
    await page.screenshot({ path: testInfo.outputPath(`protection-health-${expected.state}.png`), fullPage: true });
  });
}
