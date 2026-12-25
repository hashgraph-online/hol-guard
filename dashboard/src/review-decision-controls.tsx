import { McpDecisionChoice, type LaunchPinChoice } from "./mcp-call/mcp-decision-choice";
import { ReviewScopeControls, type ReviewScopeControlsProps } from "./review-scope-controls";

/**
 * The scope controls for a review. A simple MCP review gets the two-card
 * choice, with the wider scopes and the block rules under "More choices".
 * The start of a browser entry Guard can pin gets the same cards, with the pin first.
 * Every other review keeps the full controls.
 */
export function ReviewDecisionControls({
  simpleMcp,
  alwaysAllowLabel,
  pin = null,
  ...props
}: ReviewScopeControlsProps & { simpleMcp: boolean; alwaysAllowLabel?: string | null; pin?: LaunchPinChoice | null }) {
  if (!simpleMcp && pin === null) return <ReviewScopeControls {...props} />;
  const workspaceOnly = props.commonScopeOptions.filter((choice) => choice.value !== "artifact");
  return (
    <McpDecisionChoice
      allowScope={props.allowScope}
      rememberExactAction={props.rememberExactAction}
      retryWindowMinutes={props.retryWindowMinutes ?? 15}
      onAllowScopeChange={props.onAllowScopeChange}
      onRememberExactActionChange={props.onRememberExactActionChange}
      alwaysAllowLabel={alwaysAllowLabel}
      pin={pin}
      alwaysAvailable={props.exactActionPersistenceEligible}
      moreChoices={
        <ReviewScopeControls
          {...props}
          bare
          commonScopeOptions={workspaceOnly}
          exactActionPersistenceEligible={false}
        />
      }
    />
  );
}
