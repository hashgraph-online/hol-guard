import { expect, test, type Page } from "@playwright/test";
import { openEnabledNetworks } from "./network-settings-fixture";

test("only unsent approvals can be canceled and a racing submit is never reported as canceled", async ({ page }) => {
  await openEnabledNetworks(page);
  await page.setViewportSize({ width: 375, height: 812 });
  const calls: string[] = [];
  const sends = ["a", "b", "c"].map((id, index) => ({
    message_id: id, recipient_uaid: "uaid:aid:peer-" + id, state: index === 2 ? "accepted" : "approved",
    can_cancel: index === 0, binding: { effect_digest: id.repeat(64) },
  }));
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      pending_context_sends: sends }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/agent-network/hooks/**", route => {
    calls.push(new URL(route.request().url()).pathname);
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({});
    if (calls.length === 1) return route.fulfill({ status: 409, json: { error: "private-canary" } });
    return route.fulfill({ json: { state: "canceled", effect_digest: "a".repeat(64) } });
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Context" }).click();
  const cancel = page.getByRole("button", { name: "Cancel send" });
  await expect(cancel).toHaveCount(1);
  await cancel.press("Enter");
  await expect(page.getByText(/couldn’t confirm cancellation/i)).toBeVisible();
  await expect(page.getByText("private-canary")).toHaveCount(0);
  await cancel.click();
  await expect(page.getByText("Send canceled before delivery started.")).toBeVisible();
  await expect(cancel).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Resume delivery" })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Check delivery" })).toHaveCount(1);
  expect(calls).toEqual(Array(2).fill("/v1/agent-network/hooks/effect/" + "a".repeat(64) + "/cancel"));
});

for (const outcome of ["acknowledged", "peer_verified"] as const) {
  test(`an editable connection check requires approval before delivery (${outcome})`, async ({ page }) => {
    await checkDelivery(page, outcome);
  });
}

async function checkDelivery(page: Page, outcome: "acknowledged" | "peer_verified") {
  await openEnabledNetworks(page);
  const calls: string[] = [];
  const binding = { effect_digest: "a".repeat(64) };
  const envelope = { network_id: "team", recipient_key_id: "peer", epoch: 3, ciphertext: "sealed" };
  await page.route("**/v1/agent-network/status", route => route.fulfill({ json: {
    enabled: true, networks: 1, local_networks: [{ network_id: "team", display_name: "Team", mls_epoch: 3,
      context_recipients: [{ key_id: "peer", uaid: "uaid:aid:peer" }] }],
  } }));
  await page.route("**/v1/agent-network/context/proposals", route => route.fulfill({ json: { items: [] } }));
  await page.route("**/v1/context-assistance/workspace*", route => {
    const input = route.request().postDataJSON().input;
    if (input.action !== "list") {
      expect(input).toEqual({ action: "approve_network_context_send", scope_id: "scope", envelope });
      if (!calls.includes("refused")) {
        calls.push("refused");
        return route.fulfill({ status: 403, json: { error: "approval_gate_required", message: "private-approval-canary" } });
      }
      calls.push("approve");
    }
    return route.fulfill({ json: { schema: "guard-cigar-workspace-result.v1", data_role: true,
      result: input.action === "list" ? { scopes: [{ scope_id: "scope", app: "dashboard", workspace: "Project",
        revoked: false, retained_contexts: 0, policy_revision: binding.effect_digest, sources: [] }] } : { binding } } });
  });
  await page.route("**/v1/agent-network/encrypt", route => {
    const content = route.request().postDataJSON().context_documents;
    expect(content.disclosure_class).toBe("summary");
    expect(content.documents[0].text).toBe("Edited check");
    calls.push("encrypt");
    return route.fulfill({ json: { envelope: calls.length === 1 ? { ...envelope, recipient_key_id: "wrong" } : envelope } });
  });
  await page.route("**/v1/agent-network/hooks/effect", route => {
    expect(route.request().postDataJSON()).toEqual({ effect: "Submit", binding });
    if (!calls.includes("unavailable")) {
      calls.push("unavailable");
      return route.fulfill({ status: 503, json: { message: "private-relay-canary" } });
    }
    const state = !calls.includes("unknown") ? "unknown" : calls.includes("accepted") ? outcome : "accepted";
    calls.push(state);
    return route.fulfill({ json: { review: { decision: "allow" }, dispatch: { state } } });
  });
  await page.getByText("Browse Networks", { exact: true }).click();
  await page.getByRole("button", { name: "Team", exact: true }).click();
  await page.getByRole("navigation", { name: "Network sections" }).getByRole("button", { name: "Context" }).click();
  const recipient = page.getByRole("combobox", { name: "Recipient" });
  await expect(recipient).toHaveAccessibleDescription(/Other members have the group keys/);
  await recipient.selectOption("peer");
  await page.getByRole("combobox", { name: "CIGAR project" }).selectOption("scope");
  await page.getByRole("button", { name: "Draft a connection check" }).click();
  const note = page.getByRole("textbox", { name: /^Context/ });
  await expect(note).toBeFocused();
  await expect(note).toHaveValue(/Hello from Guard/);
  await note.fill("Edited check");
  expect(calls).toEqual([]);
  const send = page.getByRole("button", { name: "Approve and send" });
  await send.click();
  await expect(page.getByText(/Network keys changed/)).toBeVisible();
  expect(calls).toEqual(["encrypt"]);
  await send.click();
  await expect(page.getByText(/Enter your current approval credentials/)).toBeVisible();
  await expect(page.getByText("private-approval-canary")).toHaveCount(0);
  await page.getByRole("button", { name: "Retry approval" }).click();
  await expect(page.getByText(/couldn’t confirm the send/)).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  await expect(page.getByText("private-relay-canary")).toHaveCount(0);
  const another = page.getByRole("button", { name: "Write another note" });
  await expect(another).toHaveCount(0);
  const check = page.getByRole("button", { name: "Resume delivery" });
  await check.click();
  await expect(page.getByText(/waiting for relay confirmation/)).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  await expect(send).toHaveCount(0);
  await check.click();
  await expect(page.getByText("Accepted by the relay")).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toBeVisible();
  const device = page.getByRole("list", { name: "Delivery progress" }).getByRole("listitem").last();
  await expect(device).toHaveText("Received on device unverified");
  await page.getByRole("button", { name: "Check delivery" }).click();
  const verified = outcome === "peer_verified";
  await expect(device).toHaveText(verified ? "Received on device confirmed" : "Received on device unverified");
  await expect(page.getByText(verified ? "Delivery verified" : "Relay reports an acknowledgement")).toBeVisible();
  await expect(page.getByText(verified ? /may still be unread/ : /could not verify a receipt/)).toBeVisible();
  await expect(page.getByText(/Guard cannot tell whether the app opened/)).toBeVisible();
  await expect(page.getByText(/Delivery deadline/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Check delivery" })).toHaveCount(0);
  await another.click();
  await expect(note).toHaveValue("");
  expect(calls).toEqual(["encrypt", "encrypt", "refused", "approve", "unavailable", "unknown", "accepted", outcome]);
}
