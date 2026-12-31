import { expect, test, type Page } from "@playwright/test";

import {
  defaultSettingsPayload,
  emptyInventoryPayload,
  emptyPoliciesPayload,
  emptyReceiptsPayload,
  freeStateSnapshot,
} from "./fixture-states";

const DAEMON = "guardDaemon=http://127.0.0.1:4175";
const gatedSettingsPayload = {
  ...defaultSettingsPayload,
  settings: {
    ...defaultSettingsPayload.settings,
    approval_gate: {
      enabled: true,
      configured: true,
      cooldown_seconds: 0,
      cooldown_active: false,
      cooldown_expires_at: null,
      locked_until: null,
      fail_closed: true,
      strict_all_decisions: false,
      totp_enabled: false,
      totp_pending: false,
    },
  },
};
const unconfiguredSettingsPayload = {
  ...gatedSettingsPayload,
  settings: {
    ...gatedSettingsPayload.settings,
    approval_gate: {
      ...gatedSettingsPayload.settings.approval_gate,
      configured: false,
    },
  },
};
const disabledUnconfiguredSettingsPayload = {
  ...gatedSettingsPayload,
  settings: {
    ...gatedSettingsPayload.settings,
    approval_gate: {
      ...gatedSettingsPayload.settings.approval_gate,
      enabled: false,
      configured: false,
    },
  },
};

async function mountSettingsFixture(page: Page, settingsPayload = gatedSettingsPayload, persistWrites = false): Promise<{ settingsUpdates: Record<string, unknown>[] }> {
  const settingsUpdates: Record<string, unknown>[] = [];
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    let body: unknown = {};
    if (path.endsWith("/initialize")) body = { auth_token: "e2e-settings-token" };
    else if (path.endsWith("/runtime")) body = freeStateSnapshot;
    else if (path.endsWith("/requests")) {
      body = { items: [], next_cursor: null, total_pending_count: 0, total_count: 0, status: "pending" };
    } else if (path.endsWith("/receipts")) body = emptyReceiptsPayload;
    else if (path.endsWith("/policy")) body = emptyPoliciesPayload;
    else if (path.endsWith("/settings")) {
      if (route.request().method() === "POST") {
        settingsUpdates.push(JSON.parse(route.request().postData() ?? "{}") as Record<string, unknown>);
        if (persistWrites) {
          settingsPayload = { ...settingsPayload, settings: { ...settingsPayload.settings, ...settingsUpdates.at(-1)?.settings as object } };
        }
      }
      body = settingsPayload;
    }
    else if (path.endsWith("/approval-gate/totp/enroll")) {
      body = {
        ...gatedSettingsPayload,
        settings: {
          ...gatedSettingsPayload.settings,
          approval_gate: {
            ...gatedSettingsPayload.settings.approval_gate,
            totp_pending: true,
          },
        },
        enrollment: {
          manual_key: "TESTSECRET123456",
          otpauth_uri:
            "otpauth://totp/HOL%20Guard:test-device?secret=TESTSECRET123456&issuer=HOL%20Guard",
          expires_at: "2099-01-01T00:00:00Z",
        },
      };
    }
    else if (path.endsWith("/inventory")) body = emptyInventoryPayload;
    else if (path.endsWith("/diff")) body = null;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });
  return { settingsUpdates };
}

for (const width of [1365, 390]) {
  test(`blocked request radio controls work at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 900 });
    const { settingsUpdates } = await mountSettingsFixture(page, disabledUnconfiguredSettingsPayload, true);
    await page.goto(`/settings?${DAEMON}&section=approval`);
    const safe = page.getByRole("radio", { name: /Find a safe alternative/ });
    const ask = page.getByRole("radio", { name: /Ask me for approval/ });
    await expect(safe).toBeChecked();
    await safe.focus();
    await page.keyboard.press("ArrowDown");
    await expect(ask).toBeChecked();
    await page.getByRole("button", { name: "Save settings", exact: true }).click();
    await expect.poll(() => (settingsUpdates.at(-1)?.settings as Record<string, unknown>)?.blocked_request_mode).toBe("ask");
    await page.reload();
    await expect(ask).toBeChecked();
    await safe.check();
    await page.getByRole("button", { name: "Save settings", exact: true }).click();
    await expect.poll(() => (settingsUpdates.at(-1)?.settings as Record<string, unknown>)?.blocked_request_mode).toBe("safe-alternative");
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: testInfo.outputPath(`blocked-request-${width}.png`), fullPage: true });
  });
}

test("production Settings password proof submits with Enter without React bridge failures", async ({ page }) => {
  const runtimeErrors: string[] = [];
  page.on("pageerror", (error) => runtimeErrors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") runtimeErrors.push(message.text());
  });
  await mountSettingsFixture(page);

  await page.goto(`/settings?${DAEMON}&section=approval`);

  await expect(page.getByRole("tabpanel", { name: "Approval gate settings" })).toBeVisible();
  await page.getByRole("button", { name: /Approval gate/ }).click();
  await page.getByRole("button", { name: "Set up authenticator" }).click();
  await page.getByLabel("Approval password").fill("test-password");
  await page.getByLabel("Approval password").press("Enter");
  await expect(
    page.getByRole("img", { name: "Scan this QR code in Google Authenticator or another TOTP app" })
  ).toBeVisible();
  await expect(runtimeErrors).toEqual([]);
});

test("re-enabling a retained authenticator gate submits confirmed password setup", async ({ page }) => {
  const retainedSettings = {
    ...gatedSettingsPayload,
    settings: {
      ...gatedSettingsPayload.settings,
      approval_gate: {
        ...gatedSettingsPayload.settings.approval_gate,
        enabled: false,
        totp_enabled: true,
      },
    },
  };
  const { settingsUpdates } = await mountSettingsFixture(page, retainedSettings, true);
  await page.goto(`/settings?${DAEMON}&section=approval`);
  await page.getByRole("checkbox", { name: "Ask for proof on allow decisions" }).check();
  await page.getByRole("button", { name: "Save settings", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Set your approval password" });
  await expect(dialog.getByLabel("Authenticator code")).toHaveCount(0);
  await dialog.getByLabel("Password", { exact: true }).fill("synthetic-new-password");
  await expect(dialog.getByRole("button", { name: "Save settings", exact: true })).toBeDisabled();
  await dialog.getByLabel("Confirm password", { exact: true }).fill("synthetic-new-password");
  await dialog.getByRole("button", { name: "Save settings", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  expect(settingsUpdates).toHaveLength(1);
  expect(settingsUpdates[0].settings).toMatchObject({ approval_gate: {
    enabled: true,
    totp_enabled: true,
    new_password: "synthetic-new-password",
    confirm_password: "synthetic-new-password",
  } });
  await page.reload();
  await expect(page.getByRole("checkbox", { name: "Ask for proof on allow decisions" })).toBeChecked();
});

test("first-time approval password setup is discoverable beside the gate", async ({ page }) => {
  const fixture = await mountSettingsFixture(page, unconfiguredSettingsPayload);
  await page.goto(`/settings?${DAEMON}&section=approval`);

  await page.getByRole("tabpanel", { name: "Approval gate settings" }).waitFor();
  await expect(page.getByRole("button", { name: "Set up approval password" })).toBeVisible();
  await page.getByRole("button", { name: "Set up approval password" }).click();
  const setupDialog = page.getByRole("dialog", { name: "Set your approval password" });
  await expect(setupDialog).toBeVisible();
  await expect(setupDialog.getByRole("textbox", { name: "Password", exact: true })).toBeVisible();
  await expect(setupDialog.getByRole("textbox", { name: "Confirm password", exact: true })).toBeVisible();
  await setupDialog.getByRole("textbox", { name: "Password", exact: true }).fill("test-password");
  const confirmation = setupDialog.getByRole("textbox", { name: "Confirm password", exact: true });
  await confirmation.fill("different-password");
  await confirmation.press("Enter");
  await expect(setupDialog.getByRole("button", { name: "Save settings" })).toBeDisabled();
  expect(fixture.settingsUpdates).toHaveLength(0);
  await confirmation.fill("test-password");
  await confirmation.press("Enter");
  await expect.poll(() => fixture.settingsUpdates).toHaveLength(1);
  const updateSettings = fixture.settingsUpdates[0]?.settings as Record<string, unknown> | undefined;
  expect(updateSettings).toBeDefined();
  expect(Object.keys(updateSettings ?? {})).toEqual(["approval_gate"]);
});

test("approval password setup stays reachable while the gate is off", async ({ page }) => {
  const fixture = await mountSettingsFixture(page, disabledUnconfiguredSettingsPayload);
  await page.goto(`/settings?${DAEMON}&section=approval`);

  await page.getByRole("tabpanel", { name: "Approval gate settings" }).waitFor();
  await expect(page.getByRole("button", { name: "Set up approval password" })).toBeVisible();
  await expect(page.getByText("Authenticator app", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Set up approval password" }).click();
  const setupDialog = page.getByRole("dialog", { name: "Set your approval password" });
  await expect(setupDialog).toBeVisible();
  await setupDialog.getByRole("textbox", { name: "Password", exact: true }).fill("test-password");
  const confirmation = setupDialog.getByRole("textbox", { name: "Confirm password", exact: true });
  await confirmation.fill("test-password");
  await confirmation.press("Enter");
  await expect.poll(() => fixture.settingsUpdates).toHaveLength(1);
  const updateSettings = fixture.settingsUpdates[0]?.settings as Record<string, unknown> | undefined;
  const gateUpdate = updateSettings?.approval_gate as Record<string, unknown> | undefined;
  expect(gateUpdate?.enabled).toBe(true);
  expect(gateUpdate?.new_password).toBe("test-password");
});

test("cancelling first-time password setup restores the off gate state", async ({ page }) => {
  const fixture = await mountSettingsFixture(page, disabledUnconfiguredSettingsPayload);
  await page.goto(`/settings?${DAEMON}&section=approval`);

  await page.getByRole("tabpanel", { name: "Approval gate settings" }).waitFor();
  const gateToggle = page.locator("#settings-approval-gate");
  await expect(gateToggle).not.toBeChecked();
  await page.getByRole("button", { name: "Set up approval password" }).click();
  const setupDialog = page.getByRole("dialog", { name: "Set your approval password" });
  await expect(setupDialog).toBeVisible();
  await expect(gateToggle).toBeChecked();
  await setupDialog.getByRole("button", { name: "Go back" }).click();
  await expect(setupDialog).toBeHidden();
  await expect(gateToggle).not.toBeChecked();
  expect(fixture.settingsUpdates).toHaveLength(0);
});

test("Enter on Go back cancels password proof rather than confirming it", async ({ page }) => {
  const fixture = await mountSettingsFixture(page, unconfiguredSettingsPayload);
  await page.goto(`/settings?${DAEMON}&section=approval`);
  await page.getByRole("button", { name: "Set up approval password" }).click();
  const dialog = page.getByRole("dialog", { name: "Set your approval password" });
  await dialog.getByRole("textbox", { name: "Password", exact: true }).fill("test-password");
  await dialog.getByRole("textbox", { name: "Confirm password", exact: true }).fill("test-password");
  await expect(dialog.getByRole("button", { name: "Save settings" })).toBeEnabled();
  await dialog.getByRole("button", { name: "Go back" }).press("Enter");
  await expect(dialog).toBeHidden();
  expect(fixture.settingsUpdates).toHaveLength(0);
});

test("Authenticator proof submits once with Enter and stays guarded while pending", async ({ page }) => {
  const totpSettings = {
    ...gatedSettingsPayload,
    settings: {
      ...gatedSettingsPayload.settings,
      approval_gate: { ...gatedSettingsPayload.settings.approval_gate, totp_enabled: true },
    },
  };
  await mountSettingsFixture(page, totpSettings);
  let submissions = 0;
  let releaseRequest: () => void = () => {};
  const pendingRequest = new Promise<void>((resolve) => { releaseRequest = resolve; });
  await page.route("**/v1/settings", async (route) => {
    if (route.request().method() !== "POST") {
      await route.fallback();
      return;
    }
    submissions += 1;
    await pendingRequest;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(totpSettings) });
  });
  try {
    await page.goto(`/settings?${DAEMON}&section=approval`);
    await page.getByRole("button", { name: "Change password", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("New password", { exact: true }).fill("next-password");
    await dialog.getByLabel("Confirm password", { exact: true }).fill("next-password");
    const code = dialog.getByLabel("Authenticator code", { exact: true });
    await code.press("Enter");
    expect(submissions).toBe(0);
    await code.fill("123456");
    await code.press("Enter");
    await expect.poll(() => submissions).toBe(1);
    await expect(dialog.getByRole("button", { name: "Working…" })).toBeDisabled();
    await code.press("Enter");
    await dialog.locator("form").evaluate((form) => {
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    });
    expect(submissions).toBe(1);
    releaseRequest();
    await expect(dialog).toBeHidden();
    expect(submissions).toBe(1);
  } finally {
    releaseRequest();
  }
});

// The resident has committed Pulse before returning either response shape.
// Exercise the actual built Dashboard route; all requests are synthetic.
for (const projection of ["reduced", "full", "malformed"] as const) {
  test(`Pulse confirmation keeps its one-time recovery code with ${projection} settings`, async ({ page }) => {
    const runtimeErrors: string[] = [];
    page.on("pageerror", (error) => runtimeErrors.push(error.message));
    await mountSettingsFixture(page);
    const gate = { ...gatedSettingsPayload.settings.approval_gate, pulse_enabled: true, pulse_cooldown_seconds: 0 };
    const actions: string[] = [];
    await page.route("**/v1/approval-gate/pulse/enroll", async (route) => {
      const body = route.request().postDataJSON();
      const authorize = body.step === "authorize";
      actions.push(authorize ? "authorize" : "enroll");
      await route.fulfill({ json: authorize ? { status: "authorized", expires_at: "2099-01-01T00:00:00Z" } : {
        ...gatedSettingsPayload,
        pulse_enrollment: {
          status: "pending", request_id: "synthetic-pulse-request", match_code: "SYNTH1",
          yid_hint: "yid_…", decide_by: "2099-01-01T00:00:00Z",
        },
      } });
    });
    await page.route("**/v1/approval-gate/pulse/poll", async (route) => {
      actions.push("poll");
      await route.fulfill({ json: { status: "approved" } });
    });
    await page.route("**/v1/approval-gate/pulse/confirm", async (route) => {
      actions.push("confirm");
      const committed = { ...gatedSettingsPayload, settings: { ...gatedSettingsPayload.settings, approval_gate: gate } };
      let settingsReply: object = committed;
      if (projection === "reduced") settingsReply = { approval_gate: gate };
      if (projection === "malformed") settingsReply = { ...committed, settings: null };
      await route.fulfill({ json: { ...settingsReply, pulse_recovery_code: "synthetic-once" } });
    });

    await page.goto(`/settings?${DAEMON}&section=approval`);
    await expect(page.getByRole("tabpanel", { name: "Approval gate settings" })).toBeVisible();
    await page.getByRole("button", { name: /Approval gate/ }).click();
    await page.getByRole("button", { name: "Set up Pulse" }).click();
    const setup = page.getByRole("dialog", { name: "Set up Yanez Pulse" });
    await setup.getByLabel("Approval password").fill("synthetic-password");
    await setup.getByRole("button", { name: "Continue", exact: true }).click();
    await setup.getByLabel("YID agent key").fill("yak_synthetic");
    await setup.getByRole("button", { name: "Continue", exact: true }).click();
    // The UI polls at its ordinary ten-second cadence.
    await expect(setup.getByText("synthetic-once", { exact: true })).toBeVisible({ timeout: 20000 });
    await expect(setup.getByRole("button", { name: "Close Pulse setup" })).toBeHidden();
    if (projection === "malformed") {
      await expect(setup.getByText("Pulse is on. Save your recovery code, then reload settings to see the updated state.")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(setup.getByText("synthetic-once", { exact: true })).toBeVisible();
    }
    await setup.getByRole("button", { name: "I saved it" }).click();
    await expect(setup).not.toBeVisible();
    await expect(page.getByText("synthetic-once", { exact: true })).toHaveCount(0);
    if (projection === "malformed") {
      const warning = page.getByText("Pulse is on. Reload this page to see the updated settings.");
      await expect(warning).toBeVisible();
      await page.getByTestId("settings-section-nav-notifications").click();
      await expect(warning).toHaveCount(0);
      await page.getByTestId("settings-section-nav-approval").click();
      await expect(warning).toBeVisible();
      await expect(page.getByText("Refresh required", { exact: true })).toBeVisible();
      for (const name of ["Set up Pulse", "Turn off Pulse", "Lost the YID app?"]) {
        await expect(page.getByRole("button", { name })).toHaveCount(0);
      }
      const committed = { ...gatedSettingsPayload, settings: { ...gatedSettingsPayload.settings, approval_gate: gate } };
      await page.route("**/v1/settings", async (route) => route.fulfill({ json: committed }));
      await page.reload();
      await expect(warning).toHaveCount(0);
    }
    await expect(page.getByRole("button", { name: "Turn off Pulse" })).toBeVisible();
    expect(actions).toEqual(["authorize", "enroll", "poll", "confirm"]);
    expect(runtimeErrors).toEqual([]);
  });
}


// A successful mutation must stay committed even without a full settings view.
for (const action of ["disable", "recover"] as const) {
  for (const reduced of [true, false]) {
    test(`Pulse off keeps committed ${action} with ${reduced ? "reduced" : "full"} settings`, async ({ page }) => {
      const runtimeErrors: string[] = [];
      page.on("pageerror", (error) => runtimeErrors.push(error.message));
      const gate = { ...gatedSettingsPayload.settings.approval_gate, pulse_enabled: true, pulse_cooldown_seconds: 0 };
      const initial = { ...gatedSettingsPayload, settings: { ...gatedSettingsPayload.settings, approval_gate: gate } };
      const committed = { ...gate, pulse_enabled: false };
      await mountSettingsFixture(page, initial);
      const posts: Record<string, unknown>[] = [];
      await page.route(`**/v1/approval-gate/pulse/${action}`, async (route) => {
        posts.push(route.request().postDataJSON());
        await route.fulfill({ json: reduced ? { approval_gate: committed } : {
          ...initial, settings: { ...initial.settings, approval_gate: committed },
        } });
      });

      await page.goto(`/settings?${DAEMON}&section=approval`);
      await expect(page.getByRole("tabpanel", { name: "Approval gate settings" })).toBeVisible();
      await page.getByRole("button", { name: /Approval gate/ }).click();
      if (action === "recover") {
        await page.getByRole("button", { name: "Lost the YID app?" }).click();
        await page.getByLabel("Approval password", { exact: true }).fill("synthetic-password");
        await page.getByLabel("Recovery code", { exact: true }).fill("synthetic-code");
      }
      await page.getByRole("button", { name: "Turn off Pulse" }).click();
      await expect(page.getByRole("button", { name: "Set up Pulse" })).toBeVisible();
      await expect(page.getByRole("button", { name: "Turn off Pulse" })).toHaveCount(0);
      await expect(page.getByLabel("Recovery code", { exact: true })).toHaveCount(0);
      expect(posts).toHaveLength(1);
      if (action === "recover") {
        expect(posts[0]).toMatchObject({ approval_password: "synthetic-password", pulse_recovery_code: "synthetic-code" });
      }
      expect(runtimeErrors).toEqual([]);
    });
  }
}

// An accepted mutation with an unusable settings projection must not expose stale controls after tab switches.
test("Pulse refresh stays required across settings tab switches", async ({ page }) => {
  const runtimeErrors: string[] = [];
  page.on("pageerror", (error) => runtimeErrors.push(error.message));
  const gate = { ...gatedSettingsPayload.settings.approval_gate, pulse_enabled: true, pulse_cooldown_seconds: 0 };
  const initial = { ...gatedSettingsPayload, settings: { ...gatedSettingsPayload.settings, approval_gate: gate } };
  const committed = { ...initial, settings: { ...initial.settings, approval_gate: { ...gate, pulse_enabled: false } } };
  await mountSettingsFixture(page, initial);
  let posts = 0;
  await page.route("**/v1/approval-gate/pulse/disable", async (route) => {
    posts += 1;
    // The mutation committed; only the full settings projection is malformed.
    await route.fulfill({ json: { ...committed, settings: null } });
  });
  await page.goto(`/settings?${DAEMON}&section=approval`);
  await expect(page.getByRole("tabpanel", { name: "Approval gate settings" })).toBeVisible();
  const approvalTab = page.getByTestId("settings-section-nav-approval");
  await approvalTab.click();
  await page.getByRole("button", { name: "Turn off Pulse" }).click();
  const warning = page.getByText("Pulse is off. Reload this page to see the updated settings.");
  await expect(warning).toBeVisible();
  await page.getByTestId("settings-section-nav-notifications").click();
  await expect(page.getByRole("tabpanel", { name: "Notifications settings" })).toBeVisible();
  await expect(warning).toHaveCount(0);
  await approvalTab.click();
  await expect(warning).toBeVisible();
  await expect(page.getByText("Refresh required", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Turn off Pulse" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Lost the YID app?" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Set up Pulse" })).toHaveCount(0);
  expect(posts).toBe(1);
  // Only a new successful settings read can restore the management controls.
  await page.route("**/v1/settings", async (route) => route.fulfill({ json: committed }));
  await page.reload();
  await expect(page.getByRole("button", { name: "Set up Pulse" })).toBeVisible();
  await expect(warning).toHaveCount(0);
  expect(posts).toBe(1);
  expect(runtimeErrors).toEqual([]);
});
