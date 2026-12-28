import { isRecord, text } from "./browser-area-fields";

/** A password the person saved for one site. The page never receives the password itself. */
export type SavedPassword = {
  name: string;
  site: string;
  /** What an agent types in place of the password. */
  placeholder: string;
  /** The person let agents sign in on this site without asking. */
  signIn: boolean;
  /** The person already allowed an agent to use it here. */
  approved: boolean;
};

export type NewPassword = { name: string; site: string; password: string; signIn: boolean };

/** The saved passwords, or null for an answer this page cannot read. */
export function normalizePasswords(payload: unknown): SavedPassword[] | null {
  if (!isRecord(payload) || !Array.isArray(payload.secrets)) return null;
  return payload.secrets.flatMap((row) => {
    if (!isRecord(row)) return [];
    const name = text(row.name);
    const site = text(row.site);
    const placeholder = text(row.placeholder);
    if (name === null || site === null || placeholder === null) return [];
    return [{ name, site, placeholder, signIn: row.sign_in === true, approved: row.approved === true }];
  });
}

/** A name made from the site, so a person need not think of one: `shop.example.test` gives `shop`. */
export function suggestedName(site: string): string {
  const host = site.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[/:?#]/)[0] ?? "";
  const labels = host.split(".").filter((label) => label !== "" && label !== "www");
  return (labels[0] ?? "").replace(/[^a-z0-9_-]/g, "").replace(/^[-_]+/, "").slice(0, 40);
}

/** What happens when an agent signs in with it. */
export function passwordUse(saved: SavedPassword): string {
  if (saved.signIn) return "Agents may sign in here without asking";
  return saved.approved ? "You allowed agents to use it here" : "Guard asks before the first use";
}
