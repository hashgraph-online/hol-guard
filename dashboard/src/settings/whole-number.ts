/**
 * The whole number a number field holds. The browser accepts every way to write a number, so `1e2`
 * is 100. Text that is no number gives 0, which each setting's own range refuses.
 */
export function wholeNumber(text: string): number {
  const value = Math.trunc(Number(text));
  return Number.isSafeInteger(value) ? value : 0;
}
