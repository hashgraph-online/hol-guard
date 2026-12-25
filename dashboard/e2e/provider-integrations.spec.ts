import { expect, test, type Page } from "@playwright/test";

import {
  defaultSettingsPayload,
  emptyInventoryPayload,
  emptyPoliciesPayload,
  emptyReceiptsPayload,
  freeStateSnapshot,
} from "./fixture-states";

// BP-T135: the provider list in Settings > Browser, the provider page's connect dialog and the
// provider finding row at the contract widths, served by the loopback test provider's shapes.
// Every name is synthetic.

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const WIDTHS = [320, 390, 720, 800, 1024, 1440] as const;
const FIXTURE_ID = "provider.fixture-shield";
const FIXTURE_NAME = "Fixture Shield";
const CHALLENGE = "e2e-connect-challenge";
const TYPED_KEY = "e2e-typed-provider-key";

function summary(state: "not_connected" | "connected") {
  return {
    id: FIXTURE_ID,
    name: FIXTURE_NAME,
    summary: "Answers site reputation checks from a local test server.",
    verified: false,
    fixture: true,
    state,
    capabilities: ["browser.origin-reputation"],
  };
}

function detail(state: "not_connected" | "connected") {
  return {
    summary: summary(state),
    publisher_name: "Example Testkit",
    publisher_url: "https://testkit.example.test/",
    surfaces: ["browser"],
    hosts: ["reputation.example.test"],
    privacy_url: "https://testkit.example.test/privacy",
    terms_url: "https://testkit.example.test/terms",
    obtain_url: "https://testkit.example.test/keys",
    shares: ["target.origin", "guard.version"],
    enabled_opt_in_facts: [],
    settings: [{ capability: "browser.origin-reputation", effect: "tighten", require_fresh_check: false, quieted_reason_codes: [] }],
    last_verified_at_ms: state === "connected" ? Date.parse("2026-11-29T12:00:00Z") : null,
    noise: { window_days: 7, reviews: 0, allowed_through: 0, blocks: 0, would_have_reviewed: 0, quieted_reason_codes: {} },
  };
}

type ProviderCalls = {
  previews: number;
  connects: Array<Record<string, unknown>>;
  /** While true the provider page's detail read fails, as a daemon that is briefly unreachable does. */
  failDetail?: boolean;
};

function json(body: unknown, status = 200) {
  return { status, contentType: "application/json", body: JSON.stringify(body) };
}

function shellBody(path: string): unknown {
  if (path.endsWith("/initialize")) return { auth_token: "e2e-provider-integrations-token" };
  if (path.endsWith("/runtime")) return freeStateSnapshot;
  if (path.endsWith("/receipts")) return emptyReceiptsPayload;
  if (path.endsWith("/policy")) return emptyPoliciesPayload;
  if (path.endsWith("/settings")) return defaultSettingsPayload;
  if (path.endsWith("/inventory")) return emptyInventoryPayload;
  return {};
}

async function mountProviders(page: Page, calls: ProviderCalls): Promise<void> {
  let connected = false;
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const base = `/v1/integrations/providers/${FIXTURE_ID}`;
    if (path === "/v1/integrations/providers") {
      await route.fulfill(json({ providers: [summary(connected ? "connected" : "not_connected")] }));
    } else if (path === "/v1/browser/drivers") {
      await route.fulfill(json({ drivers: [] }));
    } else if (path === base) {
      await route.fulfill(
        calls.failDetail ? json({ error: "provider_request_failed" }, 500) : json(detail(connected ? "connected" : "not_connected")),
      );
    } else if (path === `${base}/connect/preview`) {
      calls.previews += 1;
      await route.fulfill(
        json({
          provider_id: FIXTURE_ID,
          shares: ["target.origin", "guard.version"],
          opt_in_facts: ["action.verb"],
          hosts: ["reputation.example.test"],
          challenge: CHALLENGE,
          expires_at_ms: Date.now() + 300_000,
        }),
      );
    } else if (path === `${base}/connect`) {
      calls.connects.push(request.postDataJSON() as Record<string, unknown>);
      connected = true;
      await route.fulfill(json(detail("connected")));
    } else {
      await route.fulfill(json(shellBody(path)));
    }
  });
}

async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  expect(fits).toBe(true);
}

function watchPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  return errors;
}

for (const width of WIDTHS) {
  test(`provider list in Settings > Browser names the fixture provider at ${width}px`, async ({ page }) => {
    const errors = watchPageErrors(page);
    await page.setViewportSize({ width, height: 900 });
    await mountProviders(page, { previews: 0, connects: [] });

    await page.goto(`/settings?section=browser&${DAEMON}`);
    await expect(page.getByRole("heading", { name: "Security providers" })).toBeVisible();
    const link = page.getByRole("link", { name: new RegExp(FIXTURE_NAME) });
    await expect(link).toBeVisible();
    await expect(link).toContainText("Test fixture");
    await expect(link).toContainText("Not connected");
    // No live placement names it, so nothing on the row is paid.
    await expect(link).not.toContainText("Sponsor");
    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });

  test(`provider row opens the provider page at ${width}px`, async ({ page }) => {
    const errors = watchPageErrors(page);
    await page.setViewportSize({ width, height: 900 });
    await mountProviders(page, { previews: 0, connects: [] });

    await page.goto(`/settings?section=browser&${DAEMON}`);
    await page.getByRole("link", { name: new RegExp(FIXTURE_NAME) }).click();
    await expect(page.getByRole("heading", { level: 1, name: FIXTURE_NAME })).toBeVisible();
    expect(new URL(page.url()).pathname).toBe(`/extensions/${FIXTURE_ID}`);
    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });

  test(`connect dialog sends the preview proof and never shows the key at ${width}px`, async ({ page }) => {
    const errors = watchPageErrors(page);
    const calls: ProviderCalls = { previews: 0, connects: [] };
    await page.setViewportSize({ width, height: 900 });
    await mountProviders(page, calls);

    await page.goto(`/extensions/${FIXTURE_ID}?${DAEMON}`);
    await expect(page.getByRole("heading", { level: 1, name: FIXTURE_NAME })).toBeVisible();
    await expect(page.getByRole("heading", { name: "What leaves this device" })).toBeVisible();
    await expectNoHorizontalOverflow(page);

    await page.getByRole("button", { name: "Connect", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: `Connect ${FIXTURE_NAME}` });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("reputation.example.test");
    await expect(dialog.getByText("Also share (optional)")).toBeVisible();
    const submit = dialog.getByRole("button", { name: "Connect and verify" });
    await expect(submit).toBeDisabled();
    await expectNoHorizontalOverflow(page);

    const keyField = dialog.getByLabel("API key");
    await expect(keyField).toHaveAttribute("type", "password");
    await keyField.fill(TYPED_KEY);
    await keyField.press("Enter");

    await expect(dialog.getByRole("status")).toContainText("Connected. Guard checked the key with the provider.");
    expect(calls.previews).toBe(1);
    expect(calls.connects).toEqual([{ key: TYPED_KEY, proof: CHALLENGE, enabled_opt_in_facts: [] }]);
    await expect(page.locator("body")).not.toContainText(TYPED_KEY);
    expect(await page.locator("input").evaluateAll((inputs, key) => inputs.some((input) => (input as HTMLInputElement).value === key), TYPED_KEY)).toBe(false);

    await dialog.getByRole("button", { name: "Done" }).click();
    await expect(dialog).toHaveCount(0);
    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });
}

test("connect dialog closes with Escape and returns focus to Connect", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await mountProviders(page, { previews: 0, connects: [] });
  await page.goto(`/extensions/${FIXTURE_ID}?${DAEMON}`);
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await connect.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: `Connect ${FIXTURE_NAME}` });
  await expect(dialog.getByLabel("API key")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(connect).toBeFocused();
});

test("a failed refresh after the connect dialog closes keeps the page, its focus and a reopened dialog", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  const calls: ProviderCalls = { previews: 0, connects: [] };
  await mountProviders(page, calls);
  await page.goto(`/extensions/${FIXTURE_ID}?${DAEMON}`);
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await connect.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: `Connect ${FIXTURE_NAME}` });
  await expect(dialog.getByLabel("API key")).toBeVisible();

  // Closing starts a refresh of the page; make that read fail, and wait until it has.
  calls.failDetail = true;
  const failedRead = page.waitForResponse(
    (response) => new URL(response.url()).pathname === `/v1/integrations/providers/${FIXTURE_ID}` && response.status() === 500,
  );
  await page.keyboard.press("Escape");
  await failedRead;
  await expect(dialog).toHaveCount(0);
  // The page was not swapped for the error card, so the Connect button kept the focus it got back.
  await expect(page.getByTestId("extensions-load-error")).toHaveCount(0);
  await expect(connect).toBeFocused();

  // A second dialog still opens and keeps what is typed into it.
  await page.keyboard.press("Enter");
  await expect(dialog.getByLabel("API key")).toBeVisible();
  await dialog.getByLabel("API key").fill("typed-in-the-reopened-dialog");
  await expect(dialog.getByLabel("API key")).toHaveValue("typed-in-the-reopened-dialog");
  await expect(page.getByRole("heading", { level: 1, name: FIXTURE_NAME })).toBeVisible();
});

const REQUEST_ID = "request-provider-finding";
const NOW = Date.now();

function findingRow(overrides: Record<string, unknown>) {
  return {
    provider_id: FIXTURE_ID,
    provider_name: FIXTURE_NAME,
    capability: "browser.origin-reputation",
    verdict: "danger",
    state: "fresh",
    reason_labels: ["Known phishing page"],
    observed_at_ms: NOW - 60_000,
    sponsored: false,
    quiet_offers: [],
    ...overrides,
  };
}

function browserRequest() {
  const toolName = "mcp__example-pilot__page_open";
  const toolInput = { url: "https://login.example.test/" };
  return {
    request_id: REQUEST_ID,
    harness: "claude-code",
    artifact_id: `tool:${toolName}`,
    artifact_name: toolName,
    artifact_type: "tool_call",
    artifact_hash: "sha256-provider-finding",
    publisher: null,
    policy_action: "require-reapproval",
    recommended_scope: "artifact",
    changed_fields: ["runtime_tool_call"],
    source_scope: "project",
    config_path: "./mcp.json",
    launch_target: toolName,
    transport: "stdio",
    review_command: `hol-guard approvals approve ${REQUEST_ID}`,
    approval_url: `http://127.0.0.1:4175/approvals/${REQUEST_ID}`,
    status: "pending",
    resolution_action: null,
    resolution_scope: null,
    reason: null,
    created_at: new Date(NOW - 30_000).toISOString(),
    resolved_at: null,
    action_envelope_json: {
      schema_version: 1,
      action_id: "act-provider-finding",
      harness: "claude-code",
      event_name: "PreToolUse",
      action_type: "mcp_tool",
      workspace: "/workspace/project",
      workspace_hash: null,
      tool_name: toolName,
      command: null,
      prompt_excerpt: null,
      prompt_text: null,
      target_paths: [],
      network_hosts: [],
      mcp_server: "example-pilot",
      mcp_tool: "page_open",
      package_manager: null,
      package_name: null,
      script_name: null,
      raw_payload_redacted: { hook_event_name: "PreToolUse", tool_name: toolName, tool_input: toolInput },
    },
    browser_card: {
      headline: "Claude Code wants to open login.example.test",
      verb: "navigate",
      site: { origin: "https://login.example.test", first_visit_in_task: true, left_granted_site: false },
      profile_line: "isolated",
      detail: { element_preview: null, input_kind: null, input_length: null, input_masked: false },
      risk_chips: [],
      provider_findings: [
        findingRow({}),
        findingRow({
          provider_id: SPONSOR_ID,
          provider_name: "Example Sponsor Check",
          verdict: "ok",
          reason_labels: [],
          sponsored: true,
        }),
      ],
      more_provider_findings: 1,
      choices: ["allow_once", "always_allow", "deny"],
      steps: [],
    },
  };
}

const SPONSOR_ID = "provider.example-sponsor";

/**
 * A valid discovery feed. Its only placement is a live sponsored listing for `providerId`, or it has
 * none when `providerId` is null.
 */
function discoveryFeed(providerId: string | null) {
  return {
    remainingLeaseMs: 600_000,
    policyAllowed: true,
    snapshot: {
      schemaVersion: "guard.extensions.discovery.v1",
      snapshotId: "snapshot-provider-e2e",
      state: "ready",
      enabled: true,
      reasonCode: null,
      generatedAt: "2026-01-01T00:00:00Z",
      leaseExpiresAt: "2099-01-01T00:00:00Z",
      placements:
        providerId === null
          ? []
          : [
              {
                publicPlacementId: `placement-${providerId}`,
                extensionId: providerId,
                product: "sponsored",
                slotIndex: 0,
                windowIndex: null,
                startsAt: "2026-01-01T00:00:00Z",
                endsAt: "2099-01-01T00:00:00Z",
                creativeVersion: "1",
                creative: { headline: "Example Sponsor headline", body: "Paid creative body copy.", brandName: "Example Sponsor" },
              },
            ],
      offers: [],
    },
  };
}

/**
 * The finding row's Sponsor label comes only from a live placement in the discovery feed (BP-T142)
 * that names that provider, so `placementFor` is what turns it on; the row's own `sponsored` flag
 * never does. The feed is always a valid one, so a case without a label is a feed that does not name
 * the row's provider, not a feed the dashboard could not read.
 */
async function mountFindingRequest(page: Page, options: { placementFor: string | null }): Promise<void> {
  const request = browserRequest();
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    let body: unknown = shellBody(path);
    if (path.endsWith("/runtime")) body = { ...freeStateSnapshot, pending_count: 1 };
    else if (path.endsWith(`/requests/${REQUEST_ID}`)) body = request;
    else if (path.endsWith("/requests")) body = { items: [request], total_pending_count: 1 };
    else if (path.endsWith("/diff")) body = null;
    else if (path === "/v1/discovery/extensions/v2/placements") body = discoveryFeed(options.placementFor);
    await route.fulfill(json(body));
  });
}

for (const width of WIDTHS) {
  test(`browser card shows provider findings at ${width}px`, async ({ page }) => {
    const errors = watchPageErrors(page);
    await page.setViewportSize({ width, height: 900 });
    await mountFindingRequest(page, { placementFor: SPONSOR_ID });

    await page.goto(`/requests/${REQUEST_ID}?${DAEMON}`);
    const card = page.locator('[data-browser-card="navigate"]');
    await expect(card).toBeVisible();
    await expect(card.getByText("Provider findings")).toBeVisible();

    const danger = card.locator(`[data-provider-finding="${FIXTURE_ID}"]`);
    await expect(danger.locator('[data-provider-verdict="danger"]')).toHaveText("Flagged as dangerous");
    await expect(danger.getByRole("list", { name: "Reasons" })).toContainText("Known phishing page");
    await expect(danger).not.toContainText("Sponsor");

    const sponsored = card.locator(`[data-provider-finding="${SPONSOR_ID}"]`);
    await expect(sponsored.locator('[data-provider-verdict="ok"]')).toHaveText("No problems found");
    await expect(sponsored.getByText("Sponsor", { exact: true })).toBeVisible();
    await expect(card.locator('[data-provider-more="1"]')).toHaveText("1 more provider");

    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });
}

const NO_LABEL_CASES: { name: string; placementFor: string | null }[] = [
  { name: "a live feed with no placements", placementFor: null },
  { name: "a live placement that names another provider", placementFor: "provider.example-other" },
];

for (const { name, placementFor } of NO_LABEL_CASES) {
  test(`a finding row marked sponsored shows no Sponsor label with ${name}`, async ({ page }) => {
    const errors = watchPageErrors(page);
    await page.setViewportSize({ width: 390, height: 900 });
    await mountFindingRequest(page, { placementFor });

    const feed = page.waitForResponse((response) => new URL(response.url()).pathname === "/v1/discovery/extensions/v2/placements");
    await page.goto(`/requests/${REQUEST_ID}?${DAEMON}`);
    expect((await feed).status()).toBe(200);
    const card = page.locator('[data-browser-card="navigate"]');
    await expect(card).toBeVisible();
    const row = card.locator(`[data-provider-finding="${SPONSOR_ID}"]`);
    await expect(row.locator('[data-provider-verdict="ok"]')).toHaveText("No problems found");
    await expect(card.getByText("Sponsor", { exact: true })).toHaveCount(0);
    expect(errors).toEqual([]);
  });
}

test("the provider page uses an answer that takes longer than one retry waits", async ({ page }) => {
  test.setTimeout(60_000);
  await mountProviders(page, { previews: 0, connects: [] });
  let reads = 0;
  await page.route(`**/v1/integrations/providers/${FIXTURE_ID}`, async (route) => {
    reads += 1;
    if (reads === 1) {
      await route.abort();
      return;
    }
    // The next retry comes due before this answer does.
    await new Promise((resolve) => setTimeout(resolve, 15_000));
    await route.fallback();
  });
  await page.goto(`/extensions/${FIXTURE_ID}?${DAEMON}`);
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: FIXTURE_NAME })).toBeVisible({ timeout: 25_000 });
  expect(reads).toBe(2);
});
