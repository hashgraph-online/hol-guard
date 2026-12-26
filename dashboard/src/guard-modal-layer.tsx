import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { ensureGuardOverlayRoot } from "./guard-overlay-root";
import { useFocusTrap } from "./use-focus-trap";

interface GuardModalLayerProps {
  ariaLabel: string;
  ariaDescribedBy?: string;
  children: ReactNode;
  onClose: () => void;
  panelClassName?: string;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
}

export function GuardModalLayer({
  ariaLabel,
  ariaDescribedBy,
  children,
  onClose,
  panelClassName = "w-full max-w-2xl",
  initialFocusRef,
}: GuardModalLayerProps) {
  const [overlayRoot, setOverlayRoot] = useState<HTMLElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const mounted = overlayRoot !== null;

  useFocusTrap(mounted, panelRef, initialFocusRef);

  useEffect(() => {
    setOverlayRoot(ensureGuardOverlayRoot());
  }, []);

  useEffect(() => {
    if (!mounted) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const previousCount = Number(document.documentElement.dataset.guardModalOpen ?? 0);
    document.documentElement.dataset.guardModalOpen = String(previousCount + 1);
    return () => {
      document.body.style.overflow = previousOverflow;
      const nextCount = Number(document.documentElement.dataset.guardModalOpen ?? 1) - 1;
      if (nextCount <= 0) {
        delete document.documentElement.dataset.guardModalOpen;
      } else {
        document.documentElement.dataset.guardModalOpen = String(nextCount);
      }
    };
  }, [mounted]);

  useEffect(() => {
    if (!mounted) return;
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
      }
    }
    document.addEventListener("keydown", handleKeyDown, true);
    return () => document.removeEventListener("keydown", handleKeyDown, true);
  }, [mounted]);

  const handleBackdropClick = (event: MouseEvent<HTMLDivElement>) => {
    if (event.target === event.currentTarget) {
      onClose();
    }
  };

  if (overlayRoot === null) {
    return null;
  }

  return createPortal(
    <div
      className="fixed inset-0 z-[200] flex items-end justify-center bg-slate-950/45 pt-[max(1rem,env(safe-area-inset-top))] pr-[max(1rem,env(safe-area-inset-right))] pb-[max(1rem,env(safe-area-inset-bottom))] pl-[max(1rem,env(safe-area-inset-left))] backdrop-blur-[2px] sm:items-center"
      onClick={handleBackdropClick}
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
      aria-describedby={ariaDescribedBy}
    >
      <div
        ref={panelRef}
        className={`relative max-h-full overflow-y-auto ${panelClassName}`}
        onClick={(event) => event.stopPropagation()}
      >
        {children}
      </div>
    </div>,
    overlayRoot,
  );
}
