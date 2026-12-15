import {
  HiMiniCheckCircle,
  HiMiniChevronDown,
  HiMiniKey,
  HiMiniLockClosed,
  HiMiniShieldCheck,
} from "react-icons/hi2";
import { SecurityBoundaryFigure } from "./security-boundary-figure";
import { backendDisplayName, type VaultBackendId } from "./types";

type VaultEducationProps = {
  backend: VaultBackendId;
  backendAvailable: boolean | null;
};

export function VaultEducation({
  backend,
  backendAvailable,
}: VaultEducationProps) {
  const storeName = backendDisplayName(backend);

  return (
    <section
      aria-labelledby="vault-education-summary"
      className="rounded-2xl border border-brand-dark/10 bg-white"
    >
      <details className="group">
        <summary
          id="vault-education-summary"
          className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-4 rounded-2xl px-5 py-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 focus-visible:ring-offset-2 sm:px-7 [&::-webkit-details-marker]:hidden"
        >
          <span className="min-w-0">
            <span className="block text-base font-semibold tracking-tight text-brand-dark">
              How Vault works at the hook level
            </span>
            <span className="mt-0.5 block text-xs leading-5 text-brand-dark/65">
              Why move keys out of .env, what Guard hooks enforce on every agent
              tool call, and the local custody boundary.
            </span>
          </span>
          <HiMiniChevronDown
            className="h-5 w-5 shrink-0 text-brand-dark/50 transition-transform duration-200 group-open:rotate-180"
            aria-hidden="true"
          />
        </summary>

        <div className="space-y-6 border-t border-brand-dark/10 px-5 pb-6 pt-6 sm:px-7">
          <div className="grid gap-4 md:grid-cols-3">
            <div className="space-y-1.5">
              <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                <HiMiniLockClosed
                  className="h-4 w-4 text-brand-blue"
                  aria-hidden="true"
                />
                1. Remove plaintext from repos
              </p>
              <p className="text-xs leading-5 text-brand-dark/75">
                Coding agents scan project folders, shell output, and pasted
                context. Sealing keys into {storeName} lets you replace raw
                secrets on disk with value-free{" "}
                <code className="font-mono">.env.guard</code> references.
              </p>
            </div>

            <div className="space-y-1.5">
              <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                <HiMiniShieldCheck
                  className="h-4 w-4 text-brand-blue"
                  aria-hidden="true"
                />
                2. Enforced on every PreToolUse hook
              </p>
              <p className="text-xs leading-5 text-brand-dark/75">
                Before an agent reads a <code className="font-mono">.env</code>{" "}
                file, dumps <code className="font-mono">env</code>/
                <code className="font-mono">printenv</code>, or passes a
                credential in a command, Guard intercepts the hook for your
                approval. Receipts log only opaque{" "}
                <code className="font-mono">guard-secret://</code> handles and
                SHA-256 digests.
              </p>
            </div>

            <div className="space-y-1.5">
              <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
                <HiMiniKey
                  className="h-4 w-4 text-brand-blue"
                  aria-hidden="true"
                />
                3. Brokered egress &amp; redaction
              </p>
              <p className="text-xs leading-5 text-brand-dark/75">
                Run commands with{" "}
                <code className="font-mono">
                  hol-guard secrets run --env-file .env.guard -- …
                </code>
                . Children receive opaque{" "}
                <code className="font-mono">gvt_</code> placeholders swapped in
                Rust only for each secret&apos;s allowlisted HTTPS hosts —
                undeclared hosts return <code className="font-mono">403</code>,
                and reflected output is redacted.
              </p>
            </div>
          </div>

          <SecurityBoundaryFigure
            backend={backend}
            backendAvailable={backendAvailable}
          />

          <div className="flex items-start gap-3 rounded-xl bg-surface-1 px-4 py-3 text-xs leading-5 text-brand-dark/75">
            <HiMiniCheckCircle
              className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue"
              aria-hidden="true"
            />
            <p>
              <span className="font-semibold text-brand-dark">
                After importing:
              </span>{" "}
              scrub plaintext values from your project&apos;s{" "}
              <code className="font-mono text-brand-dark">.env</code> file so
              agents working in that folder cannot read the old copy.
            </p>
          </div>
        </div>
      </details>
    </section>
  );
}
