import { useId, useState, type FormEvent } from "react";
import { HiMiniArrowPath, HiMiniKey, HiMiniPlus } from "react-icons/hi2";

import { BrowserProtectionApiError, removePassword, savePassword } from "./browser-area-api";
import { browserErrorMessage } from "./browser-area-model";
import { passwordUse, suggestedName, type NewPassword, type SavedPassword } from "./browser-area-passwords";
import { ACTION, Empty, Row, RowList, Section } from "./browser-area-rows";

const FIELD =
  "mt-1 min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white px-3 text-base text-brand-dark focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 sm:text-sm";
const PRIMARY =
  "inline-flex min-h-11 items-center justify-center rounded-lg bg-brand-blue px-4 text-sm font-semibold text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60";

const codeOf = (failure: unknown) => (failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed");

/** The form for a new password. The sign-in choice is ticked, and only a person can send it. */
export function PasswordForm(props: { onSaved: (name: string) => void; onCancel: () => void }) {
  const id = useId();
  const [site, setSite] = useState("");
  const [name, setName] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [signIn, setSignIn] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const shownName = name ?? suggestedName(site);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(null);
    const wanted: NewPassword = { name: shownName, site: site.trim(), password, signIn };
    try {
      await savePassword(wanted);
      props.onSaved(shownName);
    } catch (failure: unknown) {
      setError(codeOf(failure));
      setSaving(false);
    }
  };
  return (
    <form className="max-w-md space-y-4" onSubmit={(event) => void submit(event)} aria-label="Save a password">
      <label className="block text-sm font-semibold text-brand-dark">
        Site
        <input
          autoFocus
          required
          className={FIELD}
          inputMode="url"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          placeholder="shop.example.com"
          value={site}
          onChange={(event) => setSite(event.target.value)}
        />
      </label>
      <label className="block text-sm font-semibold text-brand-dark">
        Password
        <input
          required
          minLength={8}
          type="password"
          className={FIELD}
          autoComplete="new-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
      </label>
      <label className="block text-sm font-semibold text-brand-dark">
        Name
        <input
          required
          className={FIELD}
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          pattern="[a-z0-9][a-z0-9_\-]*"
          title="Small letters, digits, - and _"
          aria-describedby={`${id}-name`}
          value={shownName}
          onChange={(event) => setName(event.target.value)}
        />
        <span id={`${id}-name`} className="mt-1 block text-sm font-normal text-brand-dark/70">
          Agents see this name, never the password.
        </span>
      </label>
      <label className="flex min-h-11 items-start gap-3 text-sm text-brand-dark">
        <input
          type="checkbox"
          className="mt-0.5 size-5 shrink-0 accent-brand-blue"
          checked={signIn}
          onChange={(event) => setSignIn(event.target.checked)}
        />
        <span>
          <span className="block font-semibold">Agents may sign in here without asking</span>
          <span className="block text-brand-dark/70">Only on this site. Guard types the password, and asks after two tries in ten minutes.</span>
        </span>
      </label>
      {error === null ? null : (
        <p role="alert" className="text-sm font-medium text-brand-attention-text">
          The password was not saved. {browserErrorMessage(error)}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <button type="submit" className={PRIMARY} disabled={saving}>
          {saving ? "Saving…" : "Save password"}
        </button>
        <button type="button" className={ACTION} disabled={saving} onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function PasswordRow(props: { saved: SavedPassword; onRemoved: () => void }) {
  const { saved } = props;
  const [state, setState] = useState<"idle" | "confirm" | "removing">("idle");
  const [error, setError] = useState<string | null>(null);
  const remove = async () => {
    setState("removing");
    setError(null);
    try {
      await removePassword(saved.name);
      props.onRemoved();
    } catch (failure: unknown) {
      setError(codeOf(failure));
    } finally {
      setState("idle");
    }
  };
  const label = `${saved.name} for ${saved.site}`;
  return (
    <Row
      icon={HiMiniKey}
      action={
        state === "idle" ? (
          <button type="button" className={ACTION} onClick={() => setState("confirm")} aria-label={`Remove ${label}`}>
            Remove
          </button>
        ) : (
          <div className="flex flex-wrap gap-2">
            <button type="button" autoFocus className={ACTION} disabled={state === "removing"} onClick={() => void remove()} aria-label={`Remove ${label} now`}>
              {state === "removing" ? "Removing…" : "Remove password"}
            </button>
            <button type="button" className={ACTION} disabled={state === "removing"} onClick={() => setState("idle")}>
              Keep
            </button>
          </div>
        )
      }
    >
      <p className="break-words font-medium text-brand-dark">{saved.site}</p>
      <p className="mt-0.5 text-sm text-brand-dark/75">{passwordUse(saved)}</p>
      <p className="mt-1 break-words text-sm text-brand-dark/70">
        Tell the agent to type <code className="break-all rounded-md bg-slate-100 px-1.5 py-0.5 font-mono">{saved.placeholder}</code> in the password field.
      </p>
      {error === null ? null : (
        <p role="alert" className="mt-1 text-sm font-medium text-brand-attention-text">
          The password was not removed. {browserErrorMessage(error)}
        </p>
      )}
    </Row>
  );
}

/** Passwords Guard types for agents. `null` with no error is a Core without the route. */
export function PasswordsSection(props: { passwords: SavedPassword[] | null; loadError: string | null; onChanged: () => void }) {
  const { passwords, loadError } = props;
  const [adding, setAdding] = useState(false);
  const [saved, setSaved] = useState<string | null>(null);
  if (passwords === null && loadError === null) return null;
  const showsEmpty = passwords?.length === 0 && !adding;
  return (
    <Section
      id="browser-passwords"
      icon={HiMiniKey}
      title="Saved passwords"
      summary="Guard types these for your agents, each on its own site only. No agent sees the password."
      count={passwords?.length}
    >
      <p role="status" className={saved === null ? "sr-only" : "mb-3 text-sm font-medium text-brand-dark"}>
        {saved === null ? "" : `Saved ${saved}.`}
      </p>
      {passwords === null ? (
        <div role="alert" className="flex flex-wrap items-center gap-3 text-sm font-medium text-brand-attention-text">
          <p>Guard could not load your saved passwords. {browserErrorMessage(loadError ?? "")}</p>
          <button type="button" className={ACTION} onClick={props.onChanged}>
            <HiMiniArrowPath className="size-4" aria-hidden="true" />
            Retry
          </button>
        </div>
      ) : (
        <>
          {showsEmpty ? <Empty icon={HiMiniKey}>Save a password, and an agent can sign in without seeing it.</Empty> : null}
          {passwords.length === 0 ? null : (
            <RowList>
              {passwords.map((row) => (
                <PasswordRow key={row.name} saved={row} onRemoved={props.onChanged} />
              ))}
            </RowList>
          )}
          <div className="mt-4">
            {adding ? (
              <PasswordForm
                onCancel={() => setAdding(false)}
                onSaved={(name) => {
                  setAdding(false);
                  setSaved(name);
                  props.onChanged();
                }}
              />
            ) : (
              <button
                type="button"
                className={ACTION}
                onClick={() => {
                  setSaved(null);
                  setAdding(true);
                }}
              >
                <HiMiniPlus className="size-4" aria-hidden="true" />
                Save a password
              </button>
            )}
          </div>
        </>
      )}
    </Section>
  );
}
