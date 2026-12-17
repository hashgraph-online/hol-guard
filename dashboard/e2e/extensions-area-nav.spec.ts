import { expect, test, type Page } from "@playwright/test";

import { mount } from "./extension-control-fixtures";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";

// The guides are the ones this repository ships, so the links are matched by the guide they name.
const COMMAND_GUIDE = /\/docs\/guard\/extensions\/contributing\.md$/;
const DRIVER_GUIDE = /\/docs\/guard\/extensions\/browser-driver-contributing\.md$/;
const SPONSOR = /^https:\/\/[^/]+\/guard\/extensions\/advertise\?.*\bplacement=extensions_header\b/;

const browserData: Record<string, unknown> = {
  "/v1/browser/sessions": { sessions: [] },
  "/v1/browser/grants": { grants: [] },
  "/v1/browser/sites": { sites: [] },
  "/v1/browser/drivers": { drivers: [] },
  "/v1/integrations/providers": { providers: [] },
};

async function setup(page: Page) {
  await mount(page);
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path in browserData) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(browserData[path]) });
      return;
    }
    await route.fallback();
  });
}

const extensionsHeading = (page: Page) => page.getByRole("heading", { name: "Extensions", exact: true });
const browserHeading = (page: Page) => page.getByRole("heading", { name: "Browser", exact: true });
const areaNav = (page: Page) => page.getByRole("navigation", { name: "Extensions areas" });

async function box(locator: ReturnType<Page["locator"]>) {
  const found = await locator.boundingBox();
  expect(found).not.toBeNull();
  return found!;
}

for (const width of [1440, 1280, 1024, 390]) {
  test(`the Browser page uses the Extensions page container at width ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await setup(page);

    await page.goto(`/extensions?${DAEMON}`);
    await expect(extensionsHeading(page)).toBeVisible();
    const extensionsRoot = await box(page.getByTestId("extensions-workspace"));
    const extensionsTitle = await box(extensionsHeading(page));
    const extensionsNav = await box(areaNav(page));

    await page.goto(`/extensions/browser?${DAEMON}`);
    await expect(browserHeading(page)).toBeVisible();
    const browserRoot = await box(page.getByTestId("browser-area-workspace"));
    const browserTitle = await box(browserHeading(page));
    const browserNav = await box(areaNav(page));

    // Same left edge and same width: the Browser page is not a narrow, centered column.
    expect(Math.abs(browserRoot.x - extensionsRoot.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(browserRoot.width - extensionsRoot.width)).toBeLessThanOrEqual(1);
    expect(Math.abs(browserTitle.x - extensionsTitle.x)).toBeLessThanOrEqual(1);
    // The links to the other area are not squeezed or moved by the actions beside them.
    expect(Math.abs(browserNav.width - extensionsNav.width)).toBeLessThanOrEqual(1);
    expect(Math.abs(browserNav.x - extensionsNav.x)).toBeLessThanOrEqual(1);
    for (const name of ["Extensions", "Browser"]) {
      await expect(areaNav(page).getByRole("link", { name })).toBeVisible();
    }
    expect(await areaNav(page).evaluate((nav) => nav.scrollWidth <= nav.clientWidth)).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
}

test("Browser and Extensions are reached from each other through the same links", async ({ page }) => {
  await setup(page);
  await page.goto(`/extensions?${DAEMON}`);
  await expect(extensionsHeading(page)).toBeVisible();

  // Route destinations are links in a labelled navigation, not tabs.
  await expect(page.getByRole("tab")).toHaveCount(0);
  await expect(areaNav(page).getByRole("link", { name: "Extensions" })).toHaveAttribute("aria-current", "page");
  await expect(areaNav(page).getByRole("link", { name: "Browser" })).not.toHaveAttribute("aria-current", "page");
  await expect(areaNav(page).getByRole("link", { name: "Browser" })).toHaveAttribute("href", "/extensions/browser");

  await areaNav(page).getByRole("link", { name: "Browser" }).click();
  await expect(browserHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions/browser");
  await expect(areaNav(page).getByRole("link", { name: "Browser" })).toHaveAttribute("aria-current", "page");
  await expect(areaNav(page).getByRole("link", { name: "Extensions" })).toHaveAttribute("href", "/extensions");
  // The old chip and back link are gone, so these links are the one way between the two.
  await expect(page.getByTestId("browser-area-action")).toHaveCount(0);

  // Following the link to the area that is already open leaves the page and history as they are.
  const historyLength = await page.evaluate(() => window.history.length);
  await areaNav(page).getByRole("link", { name: "Browser" }).click();
  await expect(browserHeading(page)).toBeVisible();
  expect(await page.evaluate(() => window.history.length)).toBe(historyLength);

  await areaNav(page).getByRole("link", { name: "Extensions" }).click();
  await expect(extensionsHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions");

  await page.goBack();
  await expect(browserHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions/browser");
});

test("a modified click on an area link opens it in a new tab and leaves this one alone", async ({ page, context }) => {
  await setup(page);
  await page.goto(`/extensions?${DAEMON}`);
  await expect(extensionsHeading(page)).toBeVisible();

  const opened = context.waitForEvent("page");
  await areaNav(page).getByRole("link", { name: "Browser" }).click({ modifiers: ["ControlOrMeta"] });
  const other = await opened;
  await other.waitForURL((url) => url.pathname === "/extensions/browser");
  await other.close();

  await expect(extensionsHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions");
});

test("Browser offers the same contribute and sponsor paths as Extensions", async ({ page }) => {
  await setup(page);

  await page.goto(`/extensions?${DAEMON}`);
  await expect(extensionsHeading(page)).toBeVisible();
  await expect(page.getByTestId("contribute-extension-action")).toHaveAttribute("href", COMMAND_GUIDE);
  await expect(page.getByTestId("sponsor-extension-action")).toHaveAttribute("href", SPONSOR);
  const sponsorHref = await page.getByTestId("sponsor-extension-action").getAttribute("href");

  await page.goto(`/extensions/browser?${DAEMON}`);
  await expect(browserHeading(page)).toBeVisible();
  const contribute = page.getByTestId("contribute-extension-action");
  const sponsor = page.getByTestId("sponsor-extension-action");
  await expect(contribute).toHaveAttribute("href", DRIVER_GUIDE);
  // Sponsoring is one flow: the same link on both pages.
  await expect(sponsor).toHaveAttribute("href", sponsorHref!);
  for (const link of [contribute, sponsor]) {
    await expect(link).toHaveAttribute("target", "_blank");
    await expect(link).toHaveAttribute("rel", "noopener noreferrer");
    await expect(link).toBeVisible();
  }
  // Browser setup stays one click away.
  await expect(page.getByTestId("browser-settings-action")).toHaveAttribute("href", /\/settings\?section=browser/);
});

const PROVIDER = "provider.example-shield";
const providerDetail = {
  summary: {
    id: PROVIDER,
    name: "Example Shield",
    summary: "Answers site reputation checks from a local test server.",
    verified: false,
    fixture: true,
    state: "not_connected",
    capabilities: ["browser.origin-reputation"],
  },
  publisher_name: "Example Publisher",
  publisher_url: "https://publisher.example.test/",
  surfaces: ["browser"],
  hosts: ["reputation.example.test"],
  privacy_url: "https://publisher.example.test/privacy",
  terms_url: "https://publisher.example.test/terms",
  obtain_url: "https://publisher.example.test/keys",
  shares: ["target.origin", "guard.version"],
  enabled_opt_in_facts: [],
  settings: [{ capability: "browser.origin-reputation", effect: "tighten", require_fresh_check: false, quieted_reason_codes: [] }],
  last_verified_at_ms: null,
  noise: { window_days: 7, reviews: 0, allowed_through: 0, blocks: 0, would_have_reviewed: 0, quieted_reason_codes: {} },
};

async function routeProviders(page: Page) {
  await page.route("**/v1/integrations/providers/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    const found = path === `/v1/integrations/providers/${PROVIDER}`;
    await route.fulfill({
      status: found ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(found ? providerDetail : { error: "provider_not_found" }),
    });
  });
}

for (const width of [1440, 1024, 390]) {
  test(`a provider page and its not-found state use the Extensions page container at width ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await setup(page);
    await routeProviders(page);

    await page.goto(`/extensions?${DAEMON}`);
    await expect(extensionsHeading(page)).toBeVisible();
    const extensionsRoot = await box(page.getByTestId("extensions-workspace"));

    await page.goto(`/extensions/${PROVIDER}?${DAEMON}`);
    await expect(page.getByRole("heading", { name: "Example Shield", exact: true })).toBeVisible();
    const detailRoot = await box(page.getByTestId("provider-detail-view"));
    expect(Math.abs(detailRoot.x - extensionsRoot.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(detailRoot.width - extensionsRoot.width)).toBeLessThanOrEqual(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

    await page.goto(`/extensions/provider.missing-shield?${DAEMON}`);
    await expect(page.getByRole("heading", { name: "Provider not found", exact: true })).toBeVisible();
    const missingRoot = await box(page.getByTestId("extensions-not-found"));
    expect(Math.abs(missingRoot.x - extensionsRoot.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(missingRoot.width - extensionsRoot.width)).toBeLessThanOrEqual(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
}

test("the retired Integrations address opens Settings > Browser", async ({ page }) => {
  await setup(page);
  await routeProviders(page);
  await page.goto(`/extensions/integrations?${DAEMON}`);
  await page.waitForURL((url) => url.pathname === "/settings" && url.searchParams.get("section") === "browser");
  expect(new URL(page.url()).pathname).toBe("/settings");
});
