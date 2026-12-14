import { useEffect, useRef } from "react";
import { HiMiniXMark } from "react-icons/hi2";

type VaultDialogShellProps = {
  open: boolean;
  busy: boolean;
  titleId: string;
  title: string;
  subtitle: string;
  closeLabel: string;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
  initialFocusKey?: string | boolean;
  headerFooter?: React.ReactNode;
  onClose: () => void;
  children: React.ReactNode;
};

export function VaultDialogShell({
  open,
  busy,
  titleId,
  title,
  subtitle,
  closeLabel,
  initialFocusRef,
  initialFocusKey,
  headerFooter,
  onClose,
  children,
}: VaultDialogShellProps) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const busyRef = useRef(busy);
  busyRef.current = busy;

  const getFocusables = () =>
    Array.from(
      dialogRef.current?.querySelectorAll<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), summary",
      ) ?? [],
    ).filter((el) => {
      const closedDetails = el.closest("details:not([open])");
      return !closedDetails || el.tagName === "SUMMARY";
    });

  useEffect(() => {
    if (!open) return;
    if (initialFocusRef?.current) {
      initialFocusRef.current.focus();
      return;
    }
    if (dialogRef.current?.contains(document.activeElement)) {
      return;
    }
    const preferred = dialogRef.current?.querySelector<HTMLElement>(
      "input:not([disabled])",
    );
    (preferred ?? getFocusables()[0] ?? dialogRef.current)?.focus();
  }, [open, initialFocusKey, initialFocusRef]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!busyRef.current) onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const items = getFocusables();
      if (!items.length) {
        event.preventDefault();
        dialogRef.current?.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !busy) onClose();
      }}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="max-h-[min(840px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl outline-none"
      >
        <div className="border-b border-brand-dark/10 px-5 py-5 sm:px-7">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2
                id={titleId}
                className="text-2xl font-semibold tracking-tight text-brand-dark"
              >
                {title}
              </h2>
              <p className="mt-1.5 text-sm leading-6 text-brand-dark/75">
                {subtitle}
              </p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark disabled:opacity-40"
              aria-label={closeLabel}
            >
              <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
          {headerFooter}
        </div>
        {children}
      </div>
    </div>
  );
}
