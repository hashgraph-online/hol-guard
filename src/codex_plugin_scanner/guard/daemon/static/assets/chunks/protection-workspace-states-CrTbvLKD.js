import { r as reactExports, df as useGuardReturnCount, gO as withDeadline, gP as retryDelaySeconds, u as useGuardAwayNoticeShown, er as useAutomaticRetry, f0 as guardIsUnreachable, j as jsxRuntimeExports, az as ServiceRecoveryPanel, i as HiMiniArrowPath, gQ as retryStatus } from "../guard-dashboard.js";
const PAGE_READ_LIMIT_MS = 2e4;
function createPageRead(read, onAnswer, now = Date.now) {
  let started = 0;
  let oldestWanted = 0;
  let underWay = null;
  const start = () => {
    started += 1;
    const turn = started;
    underWay?.request.abort();
    const request = new AbortController();
    const settle = (answer) => {
      if (underWay === entry) underWay = null;
      if (turn < oldestWanted) return false;
      if ("error" in answer && turn < started) return false;
      oldestWanted = turn;
      onAnswer(answer);
      return "value" in answer;
    };
    const entry = {
      startedAt: now(),
      request,
      done: read(request.signal).then((value) => settle({ value }), (error) => settle({ error }))
    };
    underWay = entry;
    return entry.done;
  };
  return {
    /** Reads what is true now, after a change: answers to earlier reads no longer count. Tells whether it was read. */
    fresh() {
      oldestWanted = started + 1;
      return start();
    },
    /** Reads again after a failure. Settles once that read has been answered. */
    again() {
      return underWay !== null && now() - underWay.startedAt < PAGE_READ_LIMIT_MS ? underWay.done : start();
    },
    /** The page moved on; nothing that still arrives belongs to it. */
    close() {
      oldestWanted = Number.POSITIVE_INFINITY;
      underWay?.request.abort();
    }
  };
}
function readUntilAnswered(read, wait = setTimeout) {
  let stopped = false;
  let failed = 0;
  let timer;
  const run = async () => {
    const answered = await withDeadline(read(), PAGE_READ_LIMIT_MS).catch(() => false);
    if (stopped || answered) return;
    timer = wait(() => void run(), retryDelaySeconds(failed) * 1e3);
    failed += 1;
  };
  void run();
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}
function usePageRead(read, onStart, onAnswer) {
  const handlers = reactExports.useRef({ onStart, onAnswer });
  handlers.current = { onStart, onAnswer };
  const current = reactExports.useRef(null);
  reactExports.useEffect(() => {
    const pageRead = createPageRead(read, (answer) => handlers.current.onAnswer(answer));
    current.current = pageRead;
    handlers.current.onStart();
    void pageRead.fresh();
    return () => pageRead.close();
  }, [read]);
  const guardReturns = useGuardReturnCount();
  const seenReturns = reactExports.useRef(guardReturns);
  reactExports.useEffect(() => {
    if (seenReturns.current === guardReturns) return void 0;
    seenReturns.current = guardReturns;
    return readUntilAnswered(() => current.current?.fresh() ?? Promise.resolve(true));
  }, [guardReturns]);
  return reactExports.useMemo(() => ({
    fresh: () => current.current?.fresh() ?? Promise.resolve(false),
    again: () => current.current?.again() ?? Promise.resolve(false)
  }), []);
}
const EXTENSION_PANEL_CLASS = "guard-extensions-panel p-5 sm:p-6";
const EXTENSION_CHIP_CLASS = "guard-extensions-chip";
const EXTENSION_ROW_CLASS = "guard-extensions-row";
function ExtensionsLoadingState(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid min-h-[60vh] place-items-center", "aria-busy": "true", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col items-center gap-3", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "guard-skeleton h-8 w-48" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-brand-dark/70", children: props.label }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      HiMiniArrowPath,
      {
        className: "size-7 animate-spin text-brand-blue motion-reduce:animate-none",
        "aria-hidden": "true"
      }
    )
  ] }) });
}
const LIST_NOT_OPEN_YET = "catalog_read_model_unavailable";
const STARTING_LIMIT_MS = 25e3;
function ExtensionsLoadError(props) {
  const { onRetry } = props;
  const notOpenYet = props.reference === LIST_NOT_OPEN_YET || props.detail === LIST_NOT_OPEN_YET;
  const startingSince = reactExports.useRef(null);
  const [stuck, setStuck] = reactExports.useState(false);
  reactExports.useEffect(() => {
    startingSince.current = notOpenYet ? Date.now() : null;
    setStuck(false);
  }, [notOpenYet]);
  const starting = notOpenYet && !stuck;
  const alreadyShown = useGuardAwayNoticeShown();
  const retry = useAutomaticRetry(async () => {
    await onRetry();
    const since = startingSince.current;
    if (since !== null && Date.now() - since >= STARTING_LIMIT_MS) setStuck(true);
  }, { soon: starting });
  if (alreadyShown) return null;
  if (props.unreachable || guardIsUnreachable(props.detail)) {
    return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "w-full", "data-testid": "extensions-load-error", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ServiceRecoveryPanel, { retry }) });
  }
  if (starting) return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsStartingState, {});
  return /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadErrorCard, { ...props, retry });
}
function RefreshWhileShown(props) {
  const { run } = props;
  useAutomaticRetry(async () => {
    await run();
  });
  return null;
}
function ExtensionsStartingState() {
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "section",
    {
      className: "w-full rounded-2xl border border-brand-blue/15 bg-brand-blue/[0.03] p-5 sm:p-6",
      "data-testid": "extensions-starting",
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue", "aria-hidden": "true", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowPath, { className: "h-5 w-5 animate-spin motion-reduce:animate-none" }) }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", role: "status", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { className: "text-lg font-semibold tracking-tight text-brand-dark", children: "Guard is starting" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 max-w-2xl text-sm leading-relaxed text-slate-600", children: "Your extensions open here on their own in a few seconds. You don't need to do anything." })
        ] })
      ] })
    }
  );
}
function ExtensionsLoadErrorCard(props) {
  const { retry } = props;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "w-full", "data-testid": "extensions-load-error", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: `${EXTENSION_PANEL_CLASS} guard-extensions-tone-danger`, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { className: "text-xl font-semibold text-red-950", children: props.title }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", className: "mt-2 text-sm text-red-800", children: props.detail }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs font-medium text-red-900", children: "Local protection continues on this device. This page keeps trying on its own." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs tabular-nums text-red-900", "data-testid": "extensions-load-countdown", children: retryStatus(retry.trying, retry.secondsLeft) }),
    props.reference ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 text-xs text-red-900", children: [
      "Reference: ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono break-all", children: props.reference })
    ] }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        type: "button",
        onClick: retry.tryNow,
        className: "mt-4 min-h-11 rounded-xl bg-red-800 px-4 text-sm font-semibold text-white",
        children: "Try again"
      }
    )
  ] }) });
}
function ExtensionsNotFound(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "w-full", "data-testid": "extensions-not-found", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: `${EXTENSION_PANEL_CLASS} guard-extensions-tone-attention`, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { className: "font-semibold text-amber-950", children: props.title }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm text-amber-900", children: props.detail }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        type: "button",
        onClick: props.onBack,
        className: "mt-4 min-h-11 rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white",
        children: "Back to Extensions"
      }
    )
  ] }) });
}
export {
  EXTENSION_ROW_CLASS as E,
  PAGE_READ_LIMIT_MS as P,
  RefreshWhileShown as R,
  EXTENSION_PANEL_CLASS as a,
  EXTENSION_CHIP_CLASS as b,
  ExtensionsLoadingState as c,
  ExtensionsLoadError as d,
  ExtensionsNotFound as e,
  readUntilAnswered as r,
  usePageRead as u
};
