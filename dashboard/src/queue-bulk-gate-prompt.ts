/**
 * Whether to show the prompt that sends people to Settings to turn on bulk approval.
 *
 * Bulk approval only saves work when two or more actions can be approved together. With a single
 * eligible action the prompt ("Approve 1 action at once") offers nothing the card below it does not,
 * and on a phone it pushes the card being reviewed below the fold.
 */
export function shouldShowBulkGatePrompt(input: {
  hasBulkHandler: boolean;
  eligibleActionCount: number;
  gateReady: boolean;
}): boolean {
  return input.hasBulkHandler && !input.gateReady && input.eligibleActionCount >= 2;
}
