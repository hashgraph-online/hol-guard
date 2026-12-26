import { fetchBrowserProtectionApi } from "../guard-api";
import { BrowserProtectionApiError } from "./browser-area-api";
import { isRecord, text, whole } from "./browser-area-fields";

/** A site agents stay signed in on. Guard keeps the sign-in itself in the system keychain and never sends it here. */
export type SignedInSite = { site: string; keptUnix: number | null; usedUnix: number | null };

/** Only the named fields are kept, and a row without a site is dropped. */
export function normalizeSignedIn(payload: unknown): SignedInSite[] {
  if (!isRecord(payload) || !Array.isArray(payload.sites)) throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  return payload.sites.flatMap((row: unknown) => {
    const site = isRecord(row) ? text(row.site) : null;
    return isRecord(row) && site !== null ? [{ site, keptUnix: whole(row.kept_unix), usedUnix: whole(row.used_unix) }] : [];
  });
}

const day = (unix: number) => new Date(unix * 1000).toLocaleDateString();

export function signedInUse(held: SignedInSite): string {
  const kept = held.keptUnix === null ? "Agents stay signed in here" : `Signed in ${day(held.keptUnix)}`;
  return held.usedUnix === null ? `${kept}.` : `${kept}, last used ${day(held.usedUnix)}.`;
}

async function readAnswer(response: Response): Promise<unknown> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new BrowserProtectionApiError((isRecord(payload) && text(payload.error)) || "browser_request_failed", response.status);
  }
  return payload;
}

/** The kept sign-ins, or null for a Core without the route. */
export async function fetchSignedIn(): Promise<SignedInSite[] | null> {
  const response = await fetchBrowserProtectionApi("/v1/browser/signed-in");
  return response.status === 404 ? null : normalizeSignedIn(await readAnswer(response));
}

export async function forgetSignedIn(site: string): Promise<void> {
  await readAnswer(
    await fetchBrowserProtectionApi("/v1/browser/signed-in/forget", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ site }),
    }),
  );
}
