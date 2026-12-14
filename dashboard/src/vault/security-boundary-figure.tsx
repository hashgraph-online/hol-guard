import {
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

export function SecurityBoundaryFigure({
  backend,
  backendAvailable,
}: SecurityBoundaryFigureProps) {
  const storeName = backendDisplayName(backend);
  const storeLive = backendAvailable === true;

  return (
    <figure aria-labelledby="vault-boundary-caption" className="space-y-3">
      <div className="relative rounded-2xl border border-brand-dark/20 bg-white p-4 pt-6 sm:p-5 sm:pt-6">
        <span className="absolute -top-2.5 left-4 bg-white px-2 text-xs font-semibold text-brand-dark">
          Your device · 127.0.0.1 loopback only
        </span>

        <div className="grid gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr] md:items-center">
          <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5">
            <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
              <HiMiniDocumentText
                className="h-4 w-4 text-brand-dark/75"
                aria-hidden="true"
              />
              Project .env on disk
            </p>
            <p className="mt-1 text-xs leading-5 text-brand-dark/75">
              Read directly by the local daemon. Only key names and byte sizes
              preview in this browser.
            </p>
          </div>

          <div className="hidden items-center md:flex" aria-hidden="true">
            <div className="h-0.5 w-6 bg-brand-blue" />
            <div className="h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" />
          </div>

          <div className="rounded-xl border border-brand-blue/50 bg-brand-blue/[0.04] p-3.5">
            <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
              <HiMiniShieldCheck
                className="h-4 w-4 text-brand-blue"
                aria-hidden="true"
              />
              Guard Rust daemon
            </p>
            <p className="mt-1 text-xs leading-5 text-brand-dark/75">
              Verifies file digest, seals AES-256-GCM envelopes, and zeroizes
              RAM immediately.
            </p>
          </div>

          <div className="hidden items-center md:flex" aria-hidden="true">
            <div className="h-0.5 w-6 bg-brand-blue" />
            <div className="h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" />
          </div>

          <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5">
            <p className="inline-flex items-center gap-2 text-sm font-semibold text-brand-dark">
              <HiMiniLockClosed
                className="h-4 w-4 text-brand-dark/75"
                aria-hidden="true"
              />
              {storeName}
            </p>
            <p className="mt-1 text-xs leading-5 text-brand-dark/75">
              {storeLive
                ? "Ready on this device. Writes verify on read-back; fails closed if locked."
                : backendAvailable === false
                  ? "Locked or unavailable — Guard refuses writes rather than falling back to plaintext."
                  : "OS-protected store. Fails closed if locked or unavailable."}
            </p>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-dashed border-brand-dark/20 pt-3 text-xs text-brand-dark/70">
          <span className="inline-flex items-center gap-1 font-semibold text-brand-dark">
            <HiMiniXMark
              className="h-3.5 w-3.5 text-brand-dark/50"
              aria-hidden="true"
            />
            Never exposed to:
          </span>
          <span>coding agents &amp; transcripts</span>
          <span>·</span>
          <span>approval receipts</span>
          <span>·</span>
          <span>browser storage</span>
          <span>·</span>
          <span>hol.org or telemetry</span>
        </div>
      </div>

      <figcaption
        id="vault-boundary-caption"
        className="text-xs leading-5 text-brand-dark/65"
      >
        <span className="font-semibold text-brand-dark">Fig. 1</span> Local-only
        custody boundary into {storeName}. Hosted origins are blocked at the
        daemon edge and every Vault response sets{" "}
        <code className="font-mono">Cache-Control: no-store</code>.
      </figcaption>
    </figure>
  );
}
