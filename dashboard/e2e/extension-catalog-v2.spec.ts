import { expect, test, type Page, type Route } from "@playwright/test";

import {
  catalog,
  DAEMON_ORIGIN,
  extension,
  initialize,
  mount,
  type CatalogFixture,
} from "./extension-control-fixtures";

const CATALOG_V2 = "/v2/extension-controls/catalog/";

function recordCatalogRequests(page: Page): string[] {
  const paths: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.includes("/extension-controls/catalog")) paths.push(`${url.pathname}${url.search}`);
  });
  return paths;
}

function largeCatalog(): CatalogFixture {
  const base = extension();
  const permissions = Array.from({ length: 250 }, (_, index) => ({
    ...base.permissions[0]!,
    permission_id: `command.git.permission.bulk-${index}`,
    label: `Bulk permission ${index}`,
  }));
  return { ...catalog(), extensions: [{ ...base, permission_count: permissions.length, permissions }] };
}

test("first page reads only the bounded index; details load on the detail route", async ({ page }) => {
  const paths = recordCatalogRequests(page);
  await mount(page);
  await initialize(page);
  await expect(page.getByRole("button", { name: /^Git/ })).toBeVisible();

  expect(paths.length).toBeGreaterThan(0);
  expect(paths.every((path) => path.startsWith(`${CATALOG_V2}index?`))).toBe(true);
  expect(paths.some((path) => path.startsWith("/v1/extension-controls/catalog"))).toBe(false);

  await page.getByRole("button", { name: /^Git/ }).click();
  await expect(page.getByTestId("protection-module-detail")).toBeVisible();
  const detailPaths = paths.filter((path) => path.includes("/extensions/"));
  expect(detailPaths.length).toBeGreaterThan(0);
  expect(detailPaths.every((path) => path.startsWith(`${CATALOG_V2}extensions/command.git`))).toBe(true);
  expect(paths.some((path) => path.startsWith("/v1/extension-controls/catalog"))).toBe(false);
});

test("pattern search queries the daemon permission route", async ({ page }) => {
  const paths = recordCatalogRequests(page);
  await mount(page);
  await initialize(page);
  await page.getByRole("searchbox", { name: "Search command patterns" }).fill("hard reset");
  await expect(page.getByRole("region", { name: "Git patterns" })).toBeVisible();
  expect(paths.some((path) => path.startsWith(`${CATALOG_V2}permissions?`) && path.includes("q=hard+reset"))).toBe(true);
  expect(paths.some((path) => path.includes("/extensions/"))).toBe(false);
});

test("large permission collections traverse every page", async ({ page }) => {
  const paths = recordCatalogRequests(page);
  await mount(page, { catalog: largeCatalog() });
  await initialize(page);
  await page.getByRole("button", { name: /^Git/ }).click();
  await expect(page.getByTestId("protection-module-detail")).toBeVisible();
  const permissionPages = paths.filter((path) => path.startsWith(`${CATALOG_V2}extensions/command.git/permissions?`));
  expect(permissionPages).toHaveLength(3);
  expect(permissionPages.filter((path) => path.includes("cursor="))).toHaveLength(2);
});

test("a daemon without v2 falls back to the legacy catalog", async ({ page }) => {
  const paths = recordCatalogRequests(page);
  await mount(page, { catalogProtocol: "v1" });
  await initialize(page);
  await page.getByRole("button", { name: /^Git/ }).click();
  await expect(page.getByTestId("protection-module-detail")).toBeVisible();
  expect(paths.filter((path) => path === "/v1/extension-controls/catalog")).toHaveLength(1);
  expect(paths.some((path) => path.includes("/extensions/"))).toBe(false);
});

test("a replaced snapshot during a detail read asks for a fresh index", async ({ page }) => {
  const paths = recordCatalogRequests(page);
  await mount(page);
  // Two expiries: the client restarts a traversal once, then surfaces the stale snapshot.
  let expiries = 2;
  await page.route(`**${CATALOG_V2}extensions/command.git/rules**`, async (route) => {
    if (expiries <= 0) return route.fallback();
    expiries -= 1;
    await route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "catalog_snapshot_expired" }) });
  });
  await initialize(page);
  await page.getByRole("button", { name: /^Git/ }).click();
  await expect(page.getByRole("heading", { name: "Extension details unavailable" })).toBeVisible();
  const indexReads = paths.filter((path) => path.startsWith(`${CATALOG_V2}index?`)).length;
  // The error card retries by itself, so nobody has to click.
  await expect(page.getByTestId("protection-module-detail")).toBeVisible();
  expect(paths.filter((path) => path.startsWith(`${CATALOG_V2}index?`)).length).toBeGreaterThan(indexReads);
});

/** Fails every Guard read for as long as `failing` says so, then lets the fixtures answer. */
async function failWhile(page: Page, failing: () => boolean, fail: (route: Route) => Promise<void>): Promise<void> {
  // Registered after the fixtures so it wins: Playwright matches the newest route first.
  await page.route(/\/v[12]\//, (route) => (failing() ? fail(route) : route.fallback()));
}

test("Extensions reconnects by itself after Guard was away", async ({ page }) => {
  test.setTimeout(60_000);
  let away = true;
  await mount(page);
  await failWhile(page, () => away, (route) => route.abort());
  await page.goto(`/extensions?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  await expect(page.getByText(/Failed to fetch|Extensions unavailable/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Try (now|again)$/ })).toHaveCount(0);
  // Only reached when the panel stays up between tries; starting over would never count to three.
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 25_000 });

  away = false;
  await expect(page.getByRole("button", { name: /^Git/ })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId("extensions-load-error")).toHaveCount(0);
});

test("Extensions retries by itself when Guard answers with an error", async ({ page }) => {
  let failing = true;
  await mount(page);
  await failWhile(page, () => failing, (route) => (
    route.request().url().includes("/extension-controls/")
      ? route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "catalog_read_preparation_failed" }) })
      : route.fallback()
  ));
  await page.goto(`/extensions?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Guard cannot rebuild your extension list" })).toBeVisible();

  failing = false;
  await expect(page.getByRole("button", { name: /^Git/ })).toBeVisible({ timeout: 20_000 });
});

/** Guard's own status answers as soon as it runs, before the extension list does. */
function readsStatus(route: Route): boolean {
  return new URL(route.request().url()).pathname.endsWith("/v1/runtime");
}

test("Extensions opens by itself soon after Guard starts, with nothing to press", async ({ page }) => {
  test.setTimeout(90_000);
  let phase: "away" | "starting" | "ready" = "away";
  await mount(page);
  await failWhile(page, () => phase !== "ready", (route) => (
    phase === "away"
      ? route.abort()
      : readsStatus(route) ? route.fallback() : route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "catalog_read_model_unavailable" }) })
  ));
  await page.goto(`/extensions?guardDaemon=${DAEMON_ORIGIN}`);
  // Long enough away that the page is on its longest wait.
  await expect(page.getByTestId("service-recovery-countdown")).toHaveText(/in 10 seconds/, { timeout: 40_000 });
  phase = "starting";
  await expect(page.getByRole("heading", { name: "Guard is starting" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId("extensions-starting").getByRole("button")).toHaveCount(0);
  await expect(page.getByText(/Quit HOL Guard/)).toHaveCount(0);
  await page.waitForTimeout(4_000);
  phase = "ready";
  // The short wait after a start, not the long one from the outage.
  await expect(page.getByRole("button", { name: /^Git/ })).toBeVisible({ timeout: 8_000 });
});

test("Extensions stops calling it a start when only the list stays closed", async ({ page }) => {
  test.setTimeout(120_000);
  let away = false;
  await mount(page);
  await failWhile(page, () => true, (route) => {
    if (away) return route.abort();
    // Every other read answers, so the list's own quiet retries run in full.
    return route.request().url().includes("/v2/extension-controls/catalog")
      ? route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "catalog_read_model_unavailable" }) })
      : route.fallback();
  });
  await page.goto(`/extensions?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Guard is starting" })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByRole("heading", { name: "Guard cannot open your extension list" })).toBeVisible({ timeout: 45_000 });
  await expect(page.getByTestId("extensions-load-countdown")).toBeVisible();

  // Guard goes away and starts again: that is a new start, not the old fault.
  away = true;
  await expect(page.getByTestId("service-recovery-panel")).toBeVisible({ timeout: 30_000 });
  away = false;
  // The page tries again within 10 seconds, and the list then runs its own quiet retries first.
  await expect(page.getByRole("heading", { name: "Guard is starting" })).toBeVisible({ timeout: 40_000 });
});

test("Extensions keeps one retry schedule while Guard switches between no answer and an error", async ({ page }) => {
  test.setTimeout(60_000);
  let answers = false;
  await mount(page);
  // Guard's status answers throughout, so the list's own card and schedule are the ones on screen.
  await failWhile(page, () => true, (route) => {
    if (readsStatus(route)) return route.fallback();
    return answers
      ? route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "catalog_read_preparation_failed" }) })
      : route.abort();
  });
  await page.goto(`/extensions?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toBeVisible();
  answers = true;
  await expect(page.getByTestId("extensions-load-countdown")).toBeVisible({ timeout: 10_000 });
  answers = false;
  await expect(page.getByTestId("service-recovery-panel")).toBeVisible({ timeout: 10_000 });
  // The third failed try is at most 8 seconds away. Starting over would take 14.
  await expect(page.getByRole("heading", { name: "We can't connect to Guard." })).toBeVisible({ timeout: 11_000 });
});

test("a custom extension page shows one reconnecting panel while Guard is away", async ({ page }) => {
  let away = true;
  await mount(page);
  await page.route("**/v1/local-clis", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
    schema_version: "guard.daemon.local-clis.v1",
    revision: 1,
    items: [{
      cli_id: "local-cli.sample-tool", name: "Sample Tool", kind: "executable", identity_hash: "a".repeat(64),
      example_label: "sample-tool", observed_count: 1, state: "allowed", grant_revision: 1, authority_revision: 1, commands: [],
    }],
  }) }));
  await failWhile(page, () => away, (route) => route.abort());
  await page.goto(`/extensions/local-cli/local-cli.sample-tool?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toHaveCount(1);
  await page.waitForTimeout(3_000);
  await expect(page.getByRole("heading", { name: "Reconnecting to Guard" })).toHaveCount(1);
  away = false;
  await expect(page.getByRole("heading", { name: "Sample Tool" }).first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId("extensions-load-error")).toHaveCount(0);
});

test("a loaded custom extension page refreshes by itself after Guard was away", async ({ page }) => {
  let away = false;
  let name = "Sample Tool";
  let publication: string | undefined = "pending";
  await mount(page);
  await page.route("**/v1/local-clis", (route) => (away ? route.abort() : route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
    schema_version: "guard.daemon.local-clis.v1",
    revision: 1,
    items: [{
      cli_id: "local-cli.sample-tool", name, kind: "executable", identity_hash: "a".repeat(64),
      example_label: "sample-tool", observed_count: 1, state: "allowed", grant_revision: 1, authority_revision: 1, commands: [],
    }],
    ...(publication ? { native_publication: { state: publication, revision: 1 } } : {}),
  }) })));
  await page.goto(`/extensions/local-cli/local-cli.sample-tool?guardDaemon=${DAEMON_ORIGIN}`);
  await expect(page.getByRole("heading", { name: "Sample Tool" }).first()).toBeVisible();
  // The pending publication makes the page read again, and that read meets the outage.
  away = true;
  await expect(page.getByText("This list updates on its own when Guard is back.")).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("heading", { name: "Sample Tool" }).first()).toBeVisible();
  name = "Renamed Tool";
  publication = undefined;
  away = false;
  await expect(page.getByRole("heading", { name: "Renamed Tool" }).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText("This list updates on its own when Guard is back.")).toHaveCount(0);
});
