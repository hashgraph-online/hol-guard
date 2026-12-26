import { fk as browserConnectPath, j as jsxRuntimeExports, c7 as commitDashboardLocation, cC as guardAwareHref } from "../guard-dashboard.js";
function PinDriverLink(props) {
  const path = browserConnectPath({ driver: props.driver, harness: props.harness, version: props.version });
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "a",
    {
      className: props.className,
      href: typeof window === "undefined" ? path : guardAwareHref(path),
      onClick: (event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        commitDashboardLocation(guardAwareHref(path));
      },
      children: props.children
    }
  );
}
export {
  PinDriverLink as P
};
