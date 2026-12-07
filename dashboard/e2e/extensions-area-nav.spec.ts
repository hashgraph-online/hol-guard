import { expect, test, type Page } from "@playwright/test";

import { mount } from "./extension-control-fixtures";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const REPO_DOCS = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/extensions";
const SPONSOR =
  "https://hol.org/guard/extensions/advertise?source=guard_local&intent=extension-promotion&placement=extensions_header";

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

async function box(locator: ReturnType<Page["locator"]>) {
  const found = await locator.boundingBox();
  expect(found).not.toBeNull();
  return found!;
}

for (const width of [1440, 1024, 390]) {
  test(`the Browser page uses the Extensions page container at width ${width}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await setup(page);

    await page.goto(`/extensions?${DAEMON}`);
    await expect(extensionsHeading(page)).toBeVisible();
    const extensionsRoot = await box(page.getByTestId("extensions-workspace"));
    const extensionsTitle = await box(extensionsHeading(page));

    await page.goto(`/extensions/browser?${DAEMON}`);
    await expect(browserHeading(page)).toBeVisible();
    const browserRoot = await box(page.getByTestId("browser-area-workspace"));
    const browserTitle = await box(browserHeading(page));

    // Same left edge and same width: the Browser page is not a narrow, centered column.
    expect(Math.abs(browserRoot.x - extensionsRoot.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(browserRoot.width - extensionsRoot.width)).toBeLessThanOrEqual(1);
    expect(Math.abs(browserTitle.x - extensionsTitle.x)).toBeLessThanOrEqual(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
}

test("Browser and Extensions are reached from each other through the same tabs", async ({ page }) => {
  await setup(page);
  await page.goto(`/extensions?${DAEMON}`);
  await expect(extensionsHeading(page)).toBeVisible();

  const tabs = page.getByRole("tablist");
  await expect(tabs.getByRole("tab", { name: "Extensions" })).toHaveAttribute("aria-selected", "true");
  await expect(tabs.getByRole("tab", { name: "Browser" })).toHaveAttribute("aria-selected", "false");

  await tabs.getByRole("tab", { name: "Browser" }).click();
  await expect(browserHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions/browser");
  await expect(page.getByRole("tablist").getByRole("tab", { name: "Browser" })).toHaveAttribute("aria-selected", "true");
  // The old chip and back link are gone, so the tabs are the one way between the two.
  await expect(page.getByTestId("browser-area-action")).toHaveCount(0);

  await page.getByRole("tablist").getByRole("tab", { name: "Extensions" }).click();
  await expect(extensionsHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions");

  await page.goBack();
  await expect(browserHeading(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/extensions/browser");
});

test("Browser offers the same contribute and sponsor paths as Extensions", async ({ page }) => {
  await setup(page);

  await page.goto(`/extensions?${DAEMON}`);
  await expect(extensionsHeading(page)).toBeVisible();
  await expect(page.getByTestId("contribute-extension-action")).toHaveAttribute("href", `${REPO_DOCS}/contributing.md`);
  await expect(page.getByTestId("sponsor-extension-action")).toHaveAttribute("href", SPONSOR);

  await page.goto(`/extensions/browser?${DAEMON}`);
  await expect(browserHeading(page)).toBeVisible();
  const contribute = page.getByTestId("contribute-extension-action");
  const sponsor = page.getByTestId("sponsor-extension-action");
  await expect(contribute).toHaveAttribute("href", `${REPO_DOCS}/browser-driver-contributing.md`);
  await expect(sponsor).toHaveAttribute("href", SPONSOR);
  for (const link of [contribute, sponsor]) {
    await expect(link).toHaveAttribute("target", "_blank");
    await expect(link).toHaveAttribute("rel", "noopener noreferrer");
    await expect(link).toBeVisible();
  }
  // Browser setup stays one click away.
  await expect(page.getByTestId("browser-settings-action")).toHaveAttribute("href", /\/settings\?section=browser/);
});
