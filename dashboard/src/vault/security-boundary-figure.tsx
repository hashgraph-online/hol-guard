import {
  HiMiniCheckCircle,
  HiMiniDocumentText,
  HiMiniLockClosed,
  HiMiniShieldCheck,
  HiMiniXMark,
} from "react-icons/hi2";
import { backendDisplayName, type VaultBackendId } from "./types";

type SecurityBoundaryFigureProps = {
  backend: VaultBackendId;
  backendAvailable: boolean | null;
};

const CLAIMS = [
  {
    number: 1,
    title: "Your browser only previews key names",
    detail:
      "When you choose a .env file, Guard parses key names and byte lengths locally in ephemeral memory. Secret values are never rendered in the DOM, never written to localStorage, and wiped the moment import finishes or you cancel.",
  },
  {
    number: 2,
    title: "Loopback-only handoff to the Rust resident",
    detail:
      "Selected entries cross only 127.0.0.1 over your authenticated local dashboard session in bounded chunks under 48 KB. Hosted origins such as hol.org are hard-blocked, responses carry Cache-Control: no-store, and Rust zeroizes every value in RAM.",
  },
  {
    number: 3,
    title: "Sealed inside your OS keychain, never plaintext",
    detail:
      "Each value is encrypted in an AES-256-GCM authenticated envelope bound to its reference digest, written to your operating system's secure store, and verified on read-back. If the keychain is locked or unavailable, import fails closed.",
  },
] as const;

export function SecurityBoundaryFigure({
  backend,
  backendAvailable,
}: SecurityBoundaryFigureProps) {
  const storeName = backendDisplayName(backend);
  const storeLive = backendAvailable === true;

  return (
    <section
      aria-labelledby="vault-security-boundary-title"
      className="rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7"
    >
      <h2
        id="vault-security-boundary-title"
        className="max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark"
      >
        How .env import keeps every secret off disk, out of agents, and on your
        device.
      </h2>
      <p className="mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
        Only the local Guard resident touches plaintext bytes, and only long
        enough to seal them into {storeName}. Everything else sees{" "}
        <code className="font-mono text-xs text-brand-dark">
          guard-secret://
        </code>{" "}
        names.
      </p>

      <figure
        aria-labelledby="vault-boundary-caption"
        className="mt-6 space-y-4"
      >
        <div className="relative rounded-2xl border border-brand-dark/25 bg-white p-4 pt-6 sm:p-6 sm:pt-7">
          <span className="absolute -top-2.5 left-4 bg-white px-2 text-xs font-semibold text-brand-dark">
            Your device · 127.0.0.1 loopback only
          </span>

          <div className="grid gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr] md:items-center">
            <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                  <HiMiniDocumentText
                    className="h-4 w-4 text-brand-dark/75"
                    aria-hidden="true"
                  />
                  Local .env picker
                </span>
                <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white">
                  <span className="sr-only">Claim </span>1
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-5 text-brand-dark/75">
                Reads key names only in RAM. Values stay hidden and wipe on
                finish.
              </p>
            </div>

            <div className="hidden items-center md:flex" aria-hidden="true">
              <div className="h-0.5 w-6 bg-brand-blue" />
              <div className="h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" />
            </div>

            <div className="rounded-xl border border-brand-blue/50 bg-brand-blue/[0.04] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                  <HiMiniShieldCheck
                    className="h-4 w-4 text-brand-blue"
                    aria-hidden="true"
                  />
                  Guard resident
                </span>
                <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white">
                  <span className="sr-only">Claim </span>2
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-5 text-brand-dark/75">
                Loopback-only Rust edge. Seals AES-256-GCM and zeroizes RAM.
              </p>
            </div>

            <div className="hidden items-center md:flex" aria-hidden="true">
              <div className="h-0.5 w-6 bg-brand-blue" />
              <div className="h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" />
            </div>

            <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                  <HiMiniLockClosed
                    className="h-4 w-4 text-brand-dark/75"
                    aria-hidden="true"
                  />
                  {storeName}
                </span>
                <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white">
                  <span className="sr-only">Claim </span>3
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-5 text-brand-dark/75">
                {storeLive
                  ? "Reachable on this machine; writes verify on read-back. No plaintext fallback."
                  : backendAvailable === false
                    ? "Unavailable — import fails closed until unlocked."
                    : "OS-protected credential store. Fails closed if unavailable."}
              </p>
            </div>
          </div>

          <div className="mt-5 grid gap-3 border-t border-dashed border-brand-dark/25 pt-4 sm:grid-cols-2">
            <div className="rounded-xl border border-dashed border-brand-dark/25 bg-white px-3.5 py-3">
              <p className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-dark">
                <HiMiniXMark
                  className="h-4 w-4 text-brand-dark/50"
                  aria-hidden="true"
                />
                Coding agents, transcripts, and receipts
              </p>
              <p className="mt-1 text-xs leading-5 text-brand-dark/70">
                Never receive secret bytes — only opaque{" "}
                <code className="font-mono">guard-secret://</code> handles and
                SHA-256 digests.
              </p>
            </div>
            <div className="rounded-xl border border-dashed border-brand-dark/25 bg-white px-3.5 py-3">
              <p className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand-dark">
                <HiMiniXMark
                  className="h-4 w-4 text-brand-dark/50"
                  aria-hidden="true"
                />
                Browser storage, telemetry, and hol.org
              </p>
              <p className="mt-1 text-xs leading-5 text-brand-dark/70">
                Hosted origins are hard-blocked at the daemon edge. Zero values
                touch localStorage or outbound networks.
              </p>
            </div>
          </div>
        </div>

        <figcaption
          id="vault-boundary-caption"
          className="max-w-[68ch] text-xs leading-5 text-brand-dark/75"
        >
          <span className="font-semibold text-brand-dark">Fig. 1</span> Trust
          boundary for local .env import into {storeName}.{" "}
          {storeLive
            ? `${storeName} is ready on this machine.`
            : backendAvailable === false
              ? "The local OS store is currently unavailable; Guard will refuse writes rather than downgrade to plaintext."
              : "Live store status is checked whenever you open Vault on your local daemon."}
        </figcaption>
      </figure>

      <ol className="mt-6 divide-y divide-brand-dark/10 border-t border-brand-dark/10">
        {CLAIMS.map((claim) => (
          <li
            key={claim.number}
            className="grid gap-2 py-4 sm:grid-cols-[auto_1fr] sm:items-start sm:gap-4"
          >
            <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white">
              <span className="sr-only">Claim </span>
              {claim.number}
            </span>
            <div>
              <p className="text-sm font-semibold text-brand-dark">
                {claim.title}
              </p>
              <p className="mt-1 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
                {claim.detail}
              </p>
            </div>
          </li>
        ))}
      </ol>

      <div className="mt-4 flex items-start gap-3 rounded-xl bg-surface-1 px-4 py-3.5 text-xs leading-5 text-brand-dark/75">
        <HiMiniCheckCircle
          className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue"
          aria-hidden="true"
        />
        <p>
          <span className="font-semibold text-brand-dark">Honest boundary:</span>{" "}
          Vault keeps keys out of your project files, prompts, and agent logs.
          After importing, remove plaintext values from your{" "}
          <code className="font-mono text-brand-dark">.env</code> file so agents
          working in that folder cannot read the old copy.
        </p>
      </div>
    </section>
  );
}
