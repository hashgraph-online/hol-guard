import { useEffect, useRef } from "react";

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const selector = [
    'button:not([disabled])',
    'a[href]',
    'input:not([disabled])',
    'select:not([disabled])',
    'textarea:not([disabled])',
    '[tabindex]:not([tabindex="-1"])',
    '[contenteditable]',
  ].join(",");
  return Array.from(container.querySelectorAll(selector)).filter(
    (el): el is HTMLElement => el instanceof HTMLElement && el.offsetParent !== null
  );
}

/**
 * Where focus goes once the trap closes. Focus already inside means an `autoFocus` control took it,
 * so the element from before the content appeared is used. Otherwise the current element is right:
 * a dialog this one replaces has just handed focus back to its own opener.
 */
export function focusReturnTarget<T>(
  container: { contains: (element: T | null) => boolean },
  current: T | null,
  beforeContent: T | null,
): T | null {
  return container.contains(current) ? beforeContent : current;
}

export function useFocusTrap(
  active: boolean,
  containerRef: React.RefObject<HTMLElement | null>,
  initialFocusRef?: React.RefObject<HTMLElement | null>,
) {
  const previouslyFocusedRef = useRef<HTMLElement | null>(null);
  const beforeContentRef = useRef<HTMLElement | null>(null);
  const trappingRef = useRef(false);

  // Read while rendering, before the content exists and can take focus.
  if (!trappingRef.current && typeof document !== "undefined") {
    beforeContentRef.current = document.activeElement as HTMLElement | null;
  }

  useEffect(() => {
    if (!active) return;
    const container = containerRef.current;
    if (!container) return;
    const focusContainer = container;

    trappingRef.current = true;
    previouslyFocusedRef.current = focusReturnTarget<Element>(
      focusContainer,
      document.activeElement,
      beforeContentRef.current,
    ) as HTMLElement | null;

    const preferred = initialFocusRef?.current;
    if (preferred && getFocusableElements(focusContainer).some((element) => element === preferred)) {
      preferred.focus();
    } else {
      const initial = getFocusableElements(focusContainer);
      if (initial[0]) initial[0].focus();
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key !== "Tab") return;
      const focusable = getFocusableElements(focusContainer);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }
      if (event.shiftKey) {
        if (document.activeElement === first) {
          event.preventDefault();
          last?.focus();
        }
      } else if (document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    }

    focusContainer.addEventListener("keydown", handleKeyDown);
    return () => {
      trappingRef.current = false;
      focusContainer.removeEventListener("keydown", handleKeyDown);
      if (previouslyFocusedRef.current && previouslyFocusedRef.current.isConnected) {
        previouslyFocusedRef.current.focus();
      }
    };
  }, [active, containerRef, initialFocusRef]);
}
