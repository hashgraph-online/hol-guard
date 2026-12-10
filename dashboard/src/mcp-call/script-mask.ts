/**
 * Masks secret-shaped values in a browser script while keeping its code
 * readable. Masking works on single opaque words, never on ranges of text:
 * a hidden span can only stand for one key-shaped word or one run of card
 * digits. Operators, property accesses, calls, quotes, comments and brackets
 * are never part of a masked word, so however the script is written, the
 * person approving still sees what it reads, what it calls and where it
 * sends data. The script is not parsed, so comments, regular expressions,
 * template literals and joined fields cannot shift what gets hidden.
 */

export const MASKED_VALUE = "•••• hidden";

/** A word that starts with a known key prefix, after any non-word character. A JWT keeps its dots. */
const PREFIXED_KEY =
  /(?<![A-Za-z0-9])(?:(?:sk-|sk_live_|ghp_|gho_|github_pat_|xox[a-z]-|AKIA)[A-Za-z0-9_-]*|eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){0,2})/g;
/** An opaque word: letters, digits, `_` and `-` only, 24 or more. */
const OPAQUE_WORD = /(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{24,}(?![A-Za-z0-9_\-])/g;
/** A run of 13 to 19 digits, spaced or dashed, the shape of a card number. */
const CARD_DIGITS = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
/** The user name and password in a URL, between `//` and `@`. */
const URL_USERINFO = /(\/\/)[^\s/?#@'"`\\]+@/g;
/** A URL's scheme, user name and host, which names where a script sends data. */
const URL_ORIGIN = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/?#'"`\\]*/g;

/** A random-looking word mixes letters and digits; a long name like `get_user_profile_settings` does not. */
function opaque(word: string): boolean {
  return /[A-Za-z]/.test(word) && /\d/.test(word);
}

function maskWords(text: string): string {
  return text
    .replace(PREFIXED_KEY, MASKED_VALUE)
    .replace(OPAQUE_WORD, (word) => (opaque(word) ? MASKED_VALUE : word))
    .replace(CARD_DIGITS, MASKED_VALUE);
}

/** Masks secret-shaped words and URL passwords, leaving each URL's scheme and host as written. */
export function maskScriptSecrets(code: string): string {
  let shown = "";
  let last = 0;
  for (const match of code.matchAll(URL_ORIGIN)) {
    const at = match.index ?? 0;
    shown += maskWords(code.slice(last, at)) + match[0].replace(URL_USERINFO, `$1${MASKED_VALUE}@`);
    last = at + match[0].length;
  }
  return shown + maskWords(code.slice(last));
}
