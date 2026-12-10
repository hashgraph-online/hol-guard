/**
 * Masks secret-shaped values in a browser script while keeping every piece of
 * executable code visible. The script is read the way a JavaScript engine reads
 * it: comments, string literals, template literals (with their `${...}`
 * expressions read as code again, to any depth) and regular-expression
 * literals are told apart, so a quote inside a comment or a brace inside a
 * nested string cannot shift what counts as code.
 *
 * Only the text of string literals, template literals and comments is masked.
 * Code, including regular expressions, is never masked, and the origin of every
 * URL stays visible, so a masked card still shows what the script reads and
 * where it sends it.
 */

export const MASKED_VALUE = "•••• hidden";

/** A known key prefix at the start of a word or after punctuation such as `=`. */
const SECRET_PREFIX = /(?:^|[^A-Za-z0-9])(?:sk-|sk_live_|ghp_|gho_|github_pat_|xox|AKIA|eyJ)/;
/** A word that may be a key: base64 and JWT characters, 12 or more. `=` splits words. */
const KEY_WORD = /[A-Za-z0-9_\-+/.]{12,}/g;
/** A run of 13 to 19 digits, spaced or dashed, the shape of a card number. */
const CARD_DIGITS = /\d(?:[ -]?\d){12,18}/g;
/** A URL's scheme and host, which names where a script sends data. */
const URL_ORIGIN = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/?#'"`\\]*/g;
/** Text after which a `/` starts a regular expression instead of a division. */
const REGEX_AFTER =
  /(?:^|[(,=:[!&|?{};+\-*%<>~^}])$|(?:^|[^\w$])(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/;

function keyLike(word: string): boolean {
  if (SECRET_PREFIX.test(word)) return true;
  return word.length >= 20 && /[A-Za-z]/.test(word) && /\d/.test(word);
}

function maskWords(text: string): string {
  return text.replace(KEY_WORD, (word) => (keyLike(word) ? MASKED_VALUE : word)).replace(CARD_DIGITS, MASKED_VALUE);
}

/** Masks secret-shaped words in literal text, leaving each URL's origin as written. */
export function maskValue(text: string): string {
  let shown = "";
  let last = 0;
  for (const match of text.matchAll(URL_ORIGIN)) {
    const at = match.index ?? 0;
    shown += maskWords(text.slice(last, at)) + match[0];
    last = at + match[0].length;
  }
  return shown + maskWords(text.slice(last));
}

interface Scan {
  text: string;
  end: number;
}

/** A `'` or `"` string. A line break or the end of the script closes it. */
function scanString(code: string, start: number): Scan {
  const quote = code[start];
  let index = start + 1;
  while (index < code.length && code[index] !== quote && code[index] !== "\n") {
    index += code[index] === "\\" ? 2 : 1;
  }
  index = Math.min(index, code.length);
  const closed = code[index] === quote;
  return {
    text: quote + maskValue(code.slice(start + 1, index)) + (closed ? quote : ""),
    end: closed ? index + 1 : index,
  };
}

/** A template literal: its text is masked and each `${...}` is read as code. */
function scanTemplate(code: string, start: number): Scan {
  let shown = "`";
  let value = "";
  let index = start + 1;
  while (index < code.length && code[index] !== "`") {
    if (code[index] === "\\") {
      value += code.slice(index, index + 2);
      index += 2;
    } else if (code.startsWith("${", index)) {
      const expression = scanCode(code, index + 2, true);
      shown += maskValue(value) + "${" + expression.text;
      value = "";
      index = expression.end;
    } else {
      value += code[index];
      index += 1;
    }
  }
  index = Math.min(index, code.length);
  const closed = code[index] === "`";
  return { text: shown + maskValue(value) + (closed ? "`" : ""), end: closed ? index + 1 : index };
}

/** A regular-expression literal, kept as written: it is code. */
function scanRegex(code: string, start: number): Scan {
  let index = start + 1;
  let inClass = false;
  while (index < code.length && code[index] !== "\n") {
    const char = code[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === "[") inClass = true;
    else if (char === "]") inClass = false;
    else if (char === "/" && !inClass) {
      index += 1;
      while (index < code.length && /[A-Za-z]/.test(code[index])) index += 1;
      break;
    }
    index += 1;
  }
  index = Math.min(index, code.length);
  return { text: code.slice(start, index), end: index };
}

/** A `//` or `/* *\/` comment: its text is masked, since a comment runs nothing. */
function scanComment(code: string, start: number): Scan {
  const block = code[start + 1] === "*";
  const close = block ? code.indexOf("*/", start + 2) : code.indexOf("\n", start + 2);
  const end = close === -1 ? code.length : block ? close + 2 : close;
  const bodyEnd = block && close !== -1 ? close : end;
  return { text: code.slice(start, start + 2) + maskValue(code.slice(start + 2, bodyEnd)) + code.slice(bodyEnd, end), end };
}

/**
 * Reads code from `start`. Inside a template expression (`expression` true) it
 * stops after the `}` that closes the expression.
 */
function scanCode(code: string, start: number, expression: boolean): Scan {
  let shown = "";
  let depth = 0;
  let index = start;
  while (index < code.length) {
    const char = code[index];
    let scan: Scan | null = null;
    if (char === "'" || char === '"') scan = scanString(code, index);
    else if (char === "`") scan = scanTemplate(code, index);
    else if (char === "/" && (code[index + 1] === "/" || code[index + 1] === "*")) scan = scanComment(code, index);
    else if (char === "/" && REGEX_AFTER.test(shown.trimEnd())) scan = scanRegex(code, index);
    if (scan !== null) {
      shown += scan.text;
      index = scan.end;
      continue;
    }
    shown += char;
    index += 1;
    if (char === "{") depth += 1;
    else if (char === "}") {
      if (expression && depth === 0) break;
      depth = Math.max(0, depth - 1);
    }
  }
  return { text: shown, end: index };
}

/**
 * A script Core marked as holding a secret or card number still shows its
 * code: the person approving must see what will run, so a value that merely
 * looks like a key can never hide the rest of the script.
 */
export function maskScriptSecrets(code: string): string {
  return scanCode(code, 0, false).text;
}
