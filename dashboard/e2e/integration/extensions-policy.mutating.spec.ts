import type { Locator, Page } from "@playwright/test";

import { daemonApi, expect, expectNoErrorBoundary, test, type IntegrationState } from "./fixtures";

const EXTENSION_ID = "command.api-gateway";
const PERMISSION_ID = "command.api-gateway.permission.delete";
const GOVERNED_RULE_ID = "command.api-gateway.delete";
// The first save on a fresh daemon writes the control authority and recomputes
// the projection, which takes longer than the default wait.
const SAVE_TIMEOUT_MS = 60_000;

type Effective = {
  revision: number;
  catalog_digest: string;
  health: string;
  controls: { target: { kind: string; target_id: string }; state: string }[];
  projection?: { permissions: { permission_id: string; effective_state: string }[] };
};

const readEffective = (state: IntegrationState) => daemonApi<Effective>(state, "/v1/extension-controls/effective");
const permissionControl = (effective: Effective) =>
  effective.controls.find((control) => control.target.kind === "permission" && control.target.target_id === PERMISSION_ID);

async function openPolicy(page: Page) {
  await page.goto(`/extensions/${EXTENSION_ID}?tab=policy`);
  await expectNoErrorBoundary(page);
  await expect(page.locator("#extension-policy-heading")).toHaveText("Protection settings");
  return page.locator(`[data-permission-id="${PERMISSION_ID}"]`);
}

// The extension detail reloads after apply, so its transient toast cannot
// prove a durable write. Observe the real response and corroborate it with an
// independent daemon read. The regular Permissions route below also keeps the
// panel mounted so its toast can be checked against the real acknowledgement.
async function applyReviewed(page: Page, state: IntegrationState, dialog: Locator, previous: number): Promise<Effective> {
  const button = dialog.getByRole("button", { name: "Apply 1 reviewed change" });
  await expect(button).toBeDisabled();
  await dialog.getByLabel("Approval password").fill(state.approvalPassword);
  const origin = new URL(state.origin).origin;
  const acknowledgement = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === origin && url.pathname === "/v1/extension-controls/apply" && response.request().method() === "POST";
  }, { timeout: SAVE_TIMEOUT_MS }).then(async (response) => {
    expect(response.ok(), "the fixture daemon acknowledged the reviewed apply").toBe(true);
    const applied = await response.json() as {
      schema_version: string;
      status: string;
      revision: number;
      catalog_digest: string;
    };
    expect(applied.schema_version).toBe("guard.daemon.extension-controls.v1");
    expect(applied.status).toBe("applied");
    expect(Number.isSafeInteger(applied.revision)).toBe(true);
    expect(applied.revision).toBeGreaterThan(previous);
    expect(applied.catalog_digest).toMatch(/^[0-9a-f]{64}$/);
    return applied;
  });
  const [applied] = await Promise.all([acknowledgement, button.click()]);
  await expect(dialog).toBeHidden({ timeout: SAVE_TIMEOUT_MS });
  await expect.poll(async () => (await readEffective(state)).revision, { timeout: SAVE_TIMEOUT_MS })
    .toBe(applied.revision);
  const effective = await readEffective(state);
  expect(effective.revision).toBe(applied.revision);
  expect(effective.catalog_digest).toBe(applied.catalog_digest);
  return effective;
}

async function reviewAndApply(page: Page, state: IntegrationState, previous: number): Promise<Effective> {
  await expect(page.getByText("1 unsaved setting change.")).toBeVisible();
  await page.getByRole("button", { name: "Review 1 change" }).click();
  const dialog = page.getByRole("dialog", { name: "Review and apply 1 protection setting change" });
  await expect(dialog).toBeVisible({ timeout: SAVE_TIMEOUT_MS });
  return applyReviewed(page, state, dialog, previous);
}

test("blocking an extension permission needs the approval password, survives reload and can be restored", async ({ page, state }) => {
  test.setTimeout(180_000);
  const before = await readEffective(state);
  expect(permissionControl(before), "the permission starts on Guard's recommended setting").toBeUndefined();

  // Preview: choosing Block only drafts a change, and the daemon is untouched
  // until the reviewed change is proven and applied.
  let row = await openPolicy(page);
  await expect(row.getByRole("radio", { name: "Recommended" })).toHaveAttribute("aria-checked", "true");
  await row.getByRole("radio", { name: "Block" }).click();
  await expect(page.getByText("1 unsaved setting change.")).toBeVisible();
  expect(permissionControl(await readEffective(state))).toBeUndefined();

  await page.getByRole("button", { name: "Review 1 change" }).click();
  const review = page.getByRole("dialog", { name: "Review and apply 1 protection setting change" });
  await expect(review).toBeVisible({ timeout: SAVE_TIMEOUT_MS });
  await expect(review.getByText("Protection review", { exact: true }).first()).toBeVisible();
  await review.getByText("Developer details", { exact: true }).click();
  await expect(review.getByText(GOVERNED_RULE_ID, { exact: true })).toBeVisible();
  // The approved browser apply and independent daemon read agree on the block.
  const blocked = await applyReviewed(page, state, review, before.revision);
  expect(permissionControl(blocked)?.state).toBe("disabled");
  expect(blocked.projection?.permissions.find((permission) => permission.permission_id === PERMISSION_ID)?.effective_state).toBe("blocked");

  // Persistence: a fresh load still shows the block.
  row = await openPolicy(page);
  await expect(row.getByRole("radio", { name: "Block" })).toHaveAttribute("aria-checked", "true");
  await expect(row.getByRole("radio", { name: "Recommended" })).toHaveAttribute("aria-checked", "false");

  // Restore through the regular Permissions route and the same review flow.
  // Unlike the compatibility URL, this route refreshes data in place without
  // reloading the document, so the real panel's toast must name the new revision.
  await page.goto(`/extensions/${EXTENSION_ID}`);
  await expectNoErrorBoundary(page);
  await expect(page.getByTestId("protection-module-detail")).toBeVisible();
  await page.getByRole("tab", { name: "Permissions" }).click();
  row = page.locator(`[data-permission-id="${PERMISSION_ID}"]`);
  await expect(row.getByRole("radio", { name: "Block" })).toHaveAttribute("aria-checked", "true");
  await row.getByRole("radio", { name: "Recommended" }).click();
  const restored = await reviewAndApply(page, state, blocked.revision);
  expect(permissionControl(restored)).toBeUndefined();
  expect(restored.health).toBe("protected");
  const toast = page.getByTestId("extension-policy-applied-toast");
  await expect(toast).toHaveAttribute("role", "status");
  await expect(toast.getByText(`Applied · revision ${restored.revision}`, { exact: true })).toBeVisible();

  row = await openPolicy(page);
  await expect(row.getByRole("radio", { name: "Recommended" })).toHaveAttribute("aria-checked", "true");
  await expect(row.getByRole("radio", { name: "Block" })).toHaveAttribute("aria-checked", "false");
});
