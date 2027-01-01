/**
 * Runs `load` now and then every `ms` while someone can see the page.
 *
 * Approval pages stay open after they are answered, often many at once. Every
 * open page used to keep asking Guard for the whole queue, which took time
 * from the next check an agent was waiting for. A hidden page now waits, and
 * loads again as soon as it is shown.
 */
export function pollWhileVisible(load: () => void, ms: number): () => void {
  const loadIfVisible = () => {
    if (!document.hidden) load();
  };
  // The first load also runs hidden, so a page opened in the background is ready.
  load();
  const timer = window.setInterval(loadIfVisible, ms);
  document.addEventListener("visibilitychange", loadIfVisible);
  return () => {
    window.clearInterval(timer);
    document.removeEventListener("visibilitychange", loadIfVisible);
  };
}
