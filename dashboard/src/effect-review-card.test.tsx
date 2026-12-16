import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { answerEffectReview, fetchEffectDecisions, fetchEffectReviews, needsFreshCode, openEffectChallenge, readEffectReview,
  readEffectDecision, removeEffectDecision } from "./effect-review-api";
import { EffectDecisionsPanel } from "./effect-decisions-panel";
import { EffectReviewCard, EffectReviewsPanel } from "./effect-review-card";
import { presenceSigner } from "./presence-bridge";

const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
Object.defineProperty(globalThis, "window", { configurable: true, value: {
  location: { origin: "http://127.0.0.1:4174", pathname: "/", search: "", hash: "" },
  sessionStorage: storage, localStorage: storage,
} });

function present<T>(value: T | null): T {
  if (value === null) throw new Error("the review was not read");
  return value;
}

const digest = "a".repeat(64);
const wire = {
  schema: "guard.effect-review.v1",
  reviewId: "effect-synthetic-review",
  kind: "held",
  effectClass: "git.push.branch",
  tier: "held-crossing",
  effectKey: "b".repeat(64),
  effectDigest: digest,
  preview: {
    destination: "git.example.test/example-org/storefront-portal",
    operation: "push",
    items: ["refs/heads/feature/synthetic 1111111..2222222"],
  },
  choices: ["allow-once", "always-allow"],
  preselected: "allow-once",
  presenceRequired: true,
  migrated: false,
};
const gate = { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false,
  cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: true };

// The card shows the concrete effect from the staged data and both choices,
// with the narrowest one preselected.
const review = present(readEffectReview(wire));
const signer = async () => ({ signed: true });
const markup = renderToStaticMarkup(<EffectReviewCard review={review} approvalGate={gate} signer={signer} />);
assert.match(markup, /git\.example\.test\/example-org\/storefront-portal/);
assert.match(markup, /refs\/heads\/feature\/synthetic 1111111\.\.2222222/);
assert.match(markup, /Allow once/);
assert.match(markup, /Always allow/);
const radios = markup.match(/<input type="radio"[^>]*>/g) ?? [];
assert.deepEqual(
  radios.filter((radio) => radio.includes('checked=""')).map((radio) => /value="([^"]+)"/.exec(radio)?.[1]),
  ["allow-once"],
);
assert.match(markup, /Nothing has left this machine/);
assert.match(markup, /Save: Allow once/);

// Without Desktop's signer a held review still shows both choices, but sends
// the person to Desktop instead of offering a save that Guard would refuse.
const browserMarkup = renderToStaticMarkup(<EffectReviewCard review={review} approvalGate={gate} signer={null} />);
assert.match(browserMarkup, /Allow once/);
assert.match(browserMarkup, /Always allow/);
assert.match(browserMarkup, /answered in HOL Guard Desktop/);
assert.doesNotMatch(browserMarkup, /Save:/);
assert.equal(presenceSigner({}), null);
assert.equal(presenceSigner({ holGuardPresence: { sign: "not-a-function" } }), null);
const bridged = presenceSigner({ holGuardPresence: { sign: (value: unknown) => ({ echoed: value }) } });
assert.deepEqual(await bridged?.({ schema: "s", requestId: "r", purpose: "p", subject: "x", nonce: "n", expiresAt: 1 }),
  { echoed: { schema: "s", requestId: "r", purpose: "p", subject: "x", nonce: "n", expiresAt: 1 } });

const migrated = present(readEffectReview({ ...wire, migrated: true }));
assert.match(renderToStaticMarkup(<EffectReviewCard review={migrated} approvalGate={gate} />), /Answer once more/);
const proposal = present(readEffectReview({ ...wire, kind: "proposal", presenceRequired: false }));
const proposalMarkup = renderToStaticMarkup(<EffectReviewCard review={proposal} approvalGate={gate} />);
assert.match(proposalMarkup, /Guard refused this effect/);
assert.match(proposalMarkup, /Always allow/);

// A review that does not offer both choices, or carries a bad field, is not shown.
assert.equal(readEffectReview({ ...wire, choices: ["allow-once"] }), null);
assert.equal(readEffectReview({ ...wire, preselected: "deny" }), null);
assert.equal(readEffectReview({ ...wire, kind: "routine" }), null);
assert.equal(readEffectReview({ ...wire, preview: { ...wire.preview, items: [1] } }), null);

// Nothing pending renders nothing.
assert.equal(renderToStaticMarkup(<EffectReviewsPanel approvalGate={gate} load={async () => []} />), "");
assert.match(renderToStaticMarkup(<EffectReviewsPanel approvalGate={gate} load={async () => []} initial={[review]} />),
  /Effects waiting for you/);

const previousFetch = globalThis.fetch;
try {
  let submitted: Record<string, unknown> | null = null;
  let path = "";
  globalThis.fetch = async (url, init) => {
    path = String(url);
    submitted = JSON.parse(String(init?.body));
    return new Response(JSON.stringify({ answered: true, released: true, review: wire }), { status: 200 });
  };
  const answer = await answerEffectReview({ reviewId: wire.reviewId, choice: "always-allow",
    approval_password: "synthetic-proof", presence: { synthetic: "assertion" } });
  assert.equal(answer.released, true);
  assert.match(path, /\/v1\/effects\/reviews\/decision/);
  assert.equal(submitted?.["review_id"], wire.reviewId);
  assert.equal(submitted?.["choice"], "always-allow");
  assert.deepEqual(submitted?.["presence"], { synthetic: "assertion" });

  const issued = { schema: "guard.presence-challenge.v1", requestId: wire.reviewId, purpose: "effect-answer",
    subject: "c".repeat(64), nonce: "d".repeat(64), expiresAt: 1_900_000_000 };
  globalThis.fetch = async (url, init) => {
    path = String(url);
    submitted = JSON.parse(String(init?.body));
    return new Response(JSON.stringify({ challenge: issued, presenceRequired: true }), { status: 200 });
  };
  assert.deepEqual(await openEffectChallenge({ reviewId: wire.reviewId, choice: "allow-once" }), issued);
  assert.match(path, /\/v1\/effects\/reviews\/challenge/);
  assert.deepEqual(submitted, { review_id: wire.reviewId, choice: "allow-once" });
  globalThis.fetch = async () => new Response(JSON.stringify({ challenge: { ...issued, requestId: "effect-other" } }), { status: 200 });
  await assert.rejects(openEffectChallenge({ reviewId: wire.reviewId, choice: "allow-once" }), /did not issue/);
  globalThis.fetch = async () => new Response(JSON.stringify({ error: "presence_device_missing" }), { status: 403 });
  await assert.rejects(openEffectChallenge({ reviewId: wire.reviewId, choice: "allow-once" }), /Pair HOL Guard Desktop/);
  globalThis.fetch = async () => new Response(JSON.stringify({ answered: false, error: "presence_required" }), { status: 403 });
  await assert.rejects(answerEffectReview({ reviewId: wire.reviewId, choice: "allow-once" }), /Confirm this answer/);

  for (const payload of [
    { answered: false },
    { answered: true, released: true, review: { ...wire, reviewId: "effect-other" } },
    { answered: true, review: wire },
  ]) {
    globalThis.fetch = async () => new Response(JSON.stringify(payload), { status: 200 });
    await assert.rejects(answerEffectReview({ reviewId: wire.reviewId, choice: "allow-once" }), /did not confirm/);
  }
  globalThis.fetch = async () => new Response(JSON.stringify({ answered: false, error: "effect_review_not_pending" }), { status: 409 });
  await assert.rejects(answerEffectReview({ reviewId: wire.reviewId, choice: "allow-once" }), /already answered/);
  globalThis.fetch = async () => new Response(JSON.stringify({ message: "private-server-marker" }), { status: 503 });
  await assert.rejects(answerEffectReview({ reviewId: wire.reviewId, choice: "allow-once" }),
    (error: Error) => !error.message.includes("private-server-marker"));

  globalThis.fetch = async () => new Response(JSON.stringify({ reviews: [wire, { ...wire, choices: [] }] }), { status: 200 });
  assert.deepEqual((await fetchEffectReviews()).map((item) => item.reviewId), [wire.reviewId]);
  globalThis.fetch = async () => new Response("", { status: 404 });
  assert.deepEqual(await fetchEffectReviews(), []);
  // A refusal that asks for a fresh authenticator code is recognised, so the card asks for one from then on.
  globalThis.fetch = async () => new Response(JSON.stringify({ answered: false, error: "approval_gate_totp_required" }), { status: 403 });
  await assert.rejects(answerEffectReview({ reviewId: wire.reviewId, choice: "allow-once" }),
    (error: Error) => needsFreshCode(error) && /fresh authenticator code/.test(error.message));
  assert.equal(needsFreshCode(new Error("other")), false);
  // Saved answers list from the decisions route; a removal posts the id with the proof.
  const saved = { decisionId: "effect-decision-synthetic", choice: "always-allow", effectClass: "git.push.branch",
    effectKey: "e".repeat(64), effectDigest: null, createdAt: "2026-01-01T00:00:00Z" };
  globalThis.fetch = async (url) => {
    path = String(url);
    return new Response(JSON.stringify({ decisions: [saved, { ...saved, choice: "deny" }] }), { status: 200 });
  };
  assert.deepEqual(await fetchEffectDecisions(), [saved]);
  assert.match(path, /\/v1\/effects\/decisions$/);
  globalThis.fetch = async () => new Response("", { status: 404 });
  assert.deepEqual(await fetchEffectDecisions(), []);
  globalThis.fetch = async (url, init) => {
    path = String(url);
    submitted = JSON.parse(String(init?.body));
    return new Response(JSON.stringify({ removed: true }), { status: 200 });
  };
  assert.equal(await removeEffectDecision({ decisionId: saved.decisionId, approval_password: "synthetic-proof" }), true);
  assert.match(path, /\/v1\/effects\/decisions\/remove/);
  assert.equal(submitted?.["decision_id"], saved.decisionId);
  globalThis.fetch = async () => new Response(JSON.stringify({ error: "approval_gate_locked" }), { status: 403 });
  await assert.rejects(removeEffectDecision({ decisionId: saved.decisionId }), /temporarily locked/);
  globalThis.fetch = async () => new Response(JSON.stringify({ message: "private-server-marker" }), { status: 500 });
  await assert.rejects(removeEffectDecision({ decisionId: saved.decisionId }), /still applies/);
  const savedMarkup = renderToStaticMarkup(<EffectDecisionsPanel approvalGate={gate}
    initial={[present(readEffectDecision(saved))]} />);
  assert.match(savedMarkup, /Saved effect answers/);
  assert.match(savedMarkup, /Always allow/);
  assert.match(savedMarkup, /Remove/);
  assert.equal(renderToStaticMarkup(<EffectDecisionsPanel approvalGate={gate} load={async () => []} />), "");
} finally {
  globalThis.fetch = previousFetch;
}
console.log("effect review card tests passed");
