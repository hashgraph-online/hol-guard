/**
 * Masks secret-shaped values in a browser script while keeping its code
 * readable. Masking works on single opaque words, never on ranges of text:
 * a hidden span can only stand for one key-shaped word, one run of card
 * digits or the user name and password of a URL. A hidden word never holds
 * a `.`, never names a property and is never the name of a called function,
 * so the person approving still sees what the script reads, what it calls
 * and which host it sends to. A hidden word can still be a path, a host label
 * inside a string or encoded code, so the card says so. The script is not
 * parsed, so comments, regular expressions, template literals and joined
 * fields cannot shift what gets hidden.
 */

export const MASKED_VALUE = "•••• hidden";

/** A word that starts with a known key prefix, after any non-word character. */
const PREFIXED_KEY = /(?<![A-Za-z0-9_\-.])(?:sk-|sk_live_|ghp_|gho_|github_pat_|xox[a-z]-|AKIA|eyJ)[A-Za-z0-9_-]*/g;
/** An opaque word: letters, digits and `_` only, 24 or more. */
const OPAQUE_WORD = /(?<![A-Za-z0-9_\-.])[A-Za-z0-9_]{24,}(?![A-Za-z0-9_])/g;
/** A run of 13 to 19 digits, spaced or dashed, the shape of a card number. */
const CARD_DIGITS = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
/**
 * A URL authority, with or without a scheme: everything after `//` up to the
 * path, query or fragment. A protocol-relative URL is matched only after a
 * quote, `(`, `=`, `,` or the start of a line, so a `//` comment is left alone.
 */
const URL_AUTHORITY =
  /((?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/|(?<=^|['"`(=,])\/\/)([^\s/?#'"`\\]*)/gm;
/**
 * The same in plain language, where a template such as `${env/NAME}` stands for a value: its own
 * slashes do not end the authority.
 */
const PROSE_URL_AUTHORITY =
  /((?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/|(?<=^|[\s'"`(=,])\/\/)((?:\$\{[^}\n]{0,200}\}|[^\s/?#'"`\\])*)/gm;
/** Schemes that make the `//` after them the start of a web address, never of a key. */
const WEB_SCHEME = /^(?:https?|wss?|ftp):/i;
/** Template interpolation, which makes a URL's user info code rather than a literal value. */
const TEMPLATE_IN_USERINFO = /\$\{/;
/** A JSON web token: three dot-joined base64url parts, each holding a digit, the last 20 or more long. */
const JWT = /(?<![A-Za-z0-9_\-.])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_\-.])/g;

/**
 * In plain language only: a 40-character base64 word, the shape of a cloud secret key. Its `/` and
 * `+` split it into parts too short for the other patterns. In code the same shape is often a path
 * or a division, so a script never uses this pattern.
 */
const SLASHED_KEY = /(?<![A-Za-z0-9+/_.-])[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/=_-])/g;

/** A key of that shape mixes upper case, lower case and digits; a path rarely does all three. */
function mixed(word: string): boolean {
  return /[A-Z]/.test(word) && /[a-z]/.test(word) && /\d/.test(word);
}

/** A random-looking word mixes letters and digits; a long name like `get_user_profile_settings` does not. */
function opaque(word: string): boolean {
  return /[A-Za-z]/.test(word) && /\d/.test(word);
}

/**
 * A key is at least 12 characters. A key with `-` in it also needs a digit and
 * one random part of 16 or more, or `sk-offset1-total2` would hide a subtraction.
 */
function keyShaped(word: string): boolean {
  if (!word.includes("-")) {
    return word.length >= 12;
  }
  return /\d/.test(word) && word.split("-").some((part) => part.length >= 16);
}

/**
 * Finds the next `needle` at or after `from`. Each search remembers where it
 * started and what it found, so a later search inside that span reuses it and
 * a script of many unclosed comments is still read in linear time.
 */
function finder(text: string, needle: string): (from: number) => number {
  let start = Number.POSITIVE_INFINITY;
  let found = -1;
  return (from) => {
    if (from < start || (found >= 0 && found < from)) {
      start = from;
      found = text.indexOf(needle, from);
    }
    return found;
  };
}

/** A word right before `(`, even with comments between, names the called function and stays visible. */
function callChecker(text: string): (end: number) => boolean {
  const closeComment = finder(text, "*/");
  const lineEnd = finder(text, "\n");
  return (end) => {
    let at = end;
    while (at < text.length) {
      if (/\s/.test(text[at])) {
        at += 1;
      } else if (text.startsWith("/*", at)) {
        const close = closeComment(at + 2);
        if (close < 0) {
          return false;
        }
        at = close + 2;
      } else if (text.startsWith("//", at)) {
        const close = lineEnd(at + 2);
        if (close < 0) {
          return false;
        }
        at = close + 1;
      } else {
        return text[at] === "(";
      }
    }
    return false;
  };
}

/** Each part of a token is hidden on its own, so its dots stay where they were. */
function maskToken(token: string): string {
  const parts = token.split(".");
  return parts.every((part) => /\d/.test(part)) ? parts.map(() => MASKED_VALUE).join(".") : token;
}

function notCalled(): boolean {
  return false;
}

function maskWords(text: string, prose: boolean): string {
  const checker = prose ? () => notCalled : callChecker;
  const mask = (pattern: RegExp, keep: (word: string) => boolean) => (source: string) => {
    const called = checker(source);
    return source.replace(pattern, (word: string, at: number) =>
      keep(word) && !called(at + word.length) ? MASKED_VALUE : word,
    );
  };
  const tokens = (source: string) => {
    const called = checker(source);
    return source.replace(JWT, (token: string, at: number) =>
      called(at + token.length) ? token : maskToken(token),
    );
  };
  const steps = [
    tokens,
    ...(prose ? [mask(SLASHED_KEY, mixed)] : []),
    mask(PREFIXED_KEY, keyShaped),
    mask(OPAQUE_WORD, opaque),
    (source: string) => source.replace(CARD_DIGITS, MASKED_VALUE),
  ];
  return steps.reduce((source, step) => step(source), text);
}

/**
 * Hides the user name and password up to the authority's final `@`. In a script a template there is
 * code and stays visible; plain language has no templates.
 */
function maskAuthority(authority: string, prose: boolean): string {
  const at = authority.lastIndexOf("@");
  if (prose && TEMPLATE_IN_USERINFO.test(authority)) {
    const host = authority.slice(at + 1);
    return (at < 0 ? "" : MASKED_VALUE + "@") + maskWords(host, true);
  }
  if (at < 0 || (!prose && TEMPLATE_IN_USERINFO.test(authority.slice(0, at)))) {
    return authority;
  }
  return `${MASKED_VALUE}${authority.slice(at)}`;
}

/** Masks secret-shaped words and URL passwords, leaving each URL's scheme and host as written. */
export function maskScriptSecrets(code: string): string {
  return maskText(code, false);
}

/**
 * The same masking for plain language, where a word before `(` is not a function name:
 * "use <key> (read-only)" hides the key.
 */
export function maskProseSecrets(text: string): string {
  return maskText(text, true);
}

/** Where the key ends when the `//` at `start` opens a 40-character key instead of a URL, or -1. */
function slashedKeyEnd(text: string, start: number, opening: string, authority: string): number {
  if (WEB_SCHEME.test(opening) || authority.includes("@")) {
    return -1;
  }
  const run = /[A-Za-z0-9+/]{40}(?![A-Za-z0-9+/=_-])/y;
  run.lastIndex = start;
  const found = run.exec(text);
  return found !== null && mixed(found[0]) ? run.lastIndex : -1;
}

function maskText(code: string, prose: boolean): string {
  let shown = "";
  let last = 0;
  for (const match of code.matchAll(prose ? PROSE_URL_AUTHORITY : URL_AUTHORITY)) {
    const at = match.index ?? 0;
    const slashes = at + match[1].length - 2;
    const keyEnd = prose ? slashedKeyEnd(code, slashes, match[1], match[2]) : -1;
    if (keyEnd >= 0) {
      shown += maskWords(code.slice(last, at), prose) + code.slice(at, slashes) + MASKED_VALUE;
      last = keyEnd;
      continue;
    }
    shown += maskWords(code.slice(last, at), prose) + match[1] + maskAuthority(match[2], prose);
    last = at + match[0].length;
  }
  return shown + maskWords(code.slice(last), prose);
}
