/** Says that a panel could not load, and why, while Guard keeps trying in the background. */
export function PanelTrouble(props: { what: string; reason: string }) {
  return (
    <p role="status" className="text-sm text-brand-dark">
      {props.what} could not be loaded. Guard keeps trying. Reason: {props.reason}
    </p>
  );
}
