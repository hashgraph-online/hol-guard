import { r as reactExports, j as jsxRuntimeExports, z as HiMiniCheck, bC as HiMiniClipboard } from "../guard-dashboard.js";
const MAX_COLUMNS = 20;
const MAX_ROWS = 500;
function readCells(line) {
  const row = line.trim();
  const cells = [];
  let cell = "";
  for (let index = row.startsWith("|") ? 1 : 0; index < row.length; index += 1) {
    if (row[index] === "\\" && row[index + 1] === "|") {
      cell += "|";
      index += 1;
    } else if (row[index] === "|") {
      cells.push(cell.trim());
      cell = "";
    } else {
      cell += row[index];
    }
  }
  if (cell.trim() || !row.endsWith("|")) cells.push(cell.trim());
  return cells;
}
function startsTable(lines, start) {
  const rule = lines[start + 1];
  if (!lines[start].includes("|") || !rule?.includes("|") || !/^[\s|:-]+$/.test(rule)) return false;
  const columns = readCells(rule);
  return columns.length > 0 && columns.length <= MAX_COLUMNS && columns.every((cell) => /^:?-+:?$/.test(cell)) && readCells(lines[start]).length === columns.length;
}
function readTable(lines, start, endsTable) {
  const header = readCells(lines[start]);
  const rows = [];
  let next = start + 2;
  while (next < lines.length && rows.length < MAX_ROWS && lines[next].includes("|") && !endsTable(lines[next])) {
    const cells = readCells(lines[next]);
    const last = header.length - 1;
    rows.push(header.map((_, column) => column < last ? cells[column] ?? "" : cells.slice(last).join(" | ")));
    next += 1;
  }
  return { header, rows, next };
}
const MAX_SOURCE_CHARS = 64e3;
const MAX_BLOCKS = 1e3;
const MAX_LIST_ITEMS = 500;
const MAX_INLINE_NODES = 400;
const MAX_HREF_CHARS = 2e3;
const MAX_LIST_DEPTH = 2;
function safeHref(raw) {
  const href = raw.trim();
  if (!href || href.length > MAX_HREF_CHARS) return null;
  if (/[\u0000-\u001f\u007f\s]/.test(href)) return null;
  const lower = href.toLowerCase();
  if (!lower.startsWith("https://") && !lower.startsWith("http://")) return null;
  return href;
}
function pushText(nodes, text) {
  if (!text) return;
  const last = nodes[nodes.length - 1];
  if (last && last.kind === "text") {
    last.text += text;
    return;
  }
  nodes.push({ kind: "text", text });
}
function runLength(source, start, marker, max) {
  let length = 0;
  while (length < max && source[start + length] === marker) length += 1;
  return length;
}
function scanBudgetFor(source, asWritten = false) {
  return { left: source.length * 4 + 1e3, asWritten };
}
function findWithin(source, token, from, budget) {
  if (budget.left <= 0) return -1;
  const found = source.indexOf(token, from);
  const scanned = (found === -1 ? source.length : found + token.length) - from;
  budget.left -= Math.max(scanned, 1);
  return budget.left < 0 ? -1 : found;
}
const WORD_CHARACTER = /[\p{L}\p{N}]/u;
function isWordCharacter(source, position) {
  if (position < 0 || position >= source.length) return false;
  return WORD_CHARACTER.test(source[position]);
}
function underscoreOpens(source, start) {
  return !isWordCharacter(source, start - 1);
}
function underscoreCloses(source, end) {
  return !isWordCharacter(source, end);
}
function hugsWords(source, start, marker, close) {
  return source[start] === "*" && !isWordCharacter(source, start - 1) && !isWordCharacter(source, close + marker) && /\S/.test(source[start + marker]) && /\S/.test(source[close - 1]);
}
function parseInline(source, depth = 0, budget = scanBudgetFor(source)) {
  const nodes = [];
  let index = 0;
  let plain = "";
  const flush = () => {
    pushText(nodes, plain);
    plain = "";
  };
  while (index < source.length) {
    if (nodes.length >= MAX_INLINE_NODES) {
      plain += source.slice(index);
      break;
    }
    const char = source[index];
    if (char === "\n") {
      flush();
      nodes.push({ kind: "break" });
      index += 1;
      continue;
    }
    if (char === "\\" && index + 1 < source.length && /[\\`*_[\]()#>~]/.test(source[index + 1])) {
      plain += budget.asWritten ? source.slice(index, index + 2) : source[index + 1];
      index += 2;
      continue;
    }
    if (char === "`") {
      const fence = runLength(source, index, "`", 3);
      const close = findWithin(source, "`".repeat(fence), index + fence, budget);
      if (close !== -1) {
        flush();
        nodes.push({ kind: "code", text: source.slice(index + fence, close).trim() });
        index = close + fence;
        continue;
      }
    }
    if (char === "[" && depth < 3) {
      const link = readLink(source, index, depth, budget);
      if (link) {
        flush();
        nodes.push(link.node);
        index = link.next;
        continue;
      }
    }
    if ((char === "*" || char === "_") && depth < 3) {
      const marker = runLength(source, index, char, 2);
      const token = char.repeat(marker);
      let close = -1;
      if (char !== "_" || underscoreOpens(source, index)) {
        let from = index + marker;
        while (from < source.length) {
          const candidate = findWithin(source, token, from, budget);
          if (candidate === -1) break;
          if (char !== "_" || underscoreCloses(source, candidate + marker)) {
            close = candidate;
            break;
          }
          from = candidate + marker;
        }
      }
      if (close > index + marker && (!budget.asWritten || hugsWords(source, index, marker, close))) {
        const inner = source.slice(index + marker, close);
        flush();
        nodes.push(
          marker === 2 ? { kind: "strong", children: parseInline(inner, depth + 1, budget) } : { kind: "emphasis", children: parseInline(inner, depth + 1, budget) }
        );
        index = close + marker;
        continue;
      }
    }
    if (char === "h" && source.startsWith("http", index)) {
      const bare = readBareUrl(source, index, budget);
      if (bare) {
        flush();
        nodes.push(bare.node);
        index = bare.next;
        continue;
      }
    }
    plain += char;
    index += 1;
  }
  flush();
  return nodes;
}
function readLink(source, start, depth, budget) {
  if (budget.left <= 0) return null;
  let cursor = start + 1;
  let open = 1;
  while (cursor < source.length && open > 0) {
    budget.left -= 1;
    if (budget.left < 0) return null;
    const char = source[cursor];
    if (char === "\\") {
      cursor += 2;
      continue;
    }
    if (char === "[") open += 1;
    if (char === "]") open -= 1;
    cursor += 1;
  }
  if (open !== 0 || source[cursor] !== "(") return null;
  const labelEnd = cursor - 1;
  let hrefCursor = cursor + 1;
  let parens = 1;
  while (hrefCursor < source.length && parens > 0) {
    budget.left -= 1;
    if (budget.left < 0) return null;
    const char = source[hrefCursor];
    if (char === "(") parens += 1;
    if (char === ")") parens -= 1;
    if (parens === 0) break;
    hrefCursor += 1;
  }
  if (parens !== 0) return null;
  const label = source.slice(start + 1, labelEnd);
  const href = safeHref(source.slice(cursor + 1, hrefCursor));
  const children = parseInline(label, depth + 1, budget);
  return {
    node: href ? { kind: "link", href, children } : { kind: "emphasis", children },
    next: hrefCursor + 1
  };
}
function readBareUrl(source, start, budget) {
  if (budget.left <= 0) return null;
  let end = start;
  while (end < source.length && !/[\s<>"'`)\]]/.test(source[end])) end += 1;
  budget.left -= end - start;
  while (end > start && /[.,;:!?]/.test(source[end - 1])) end -= 1;
  const href = safeHref(source.slice(start, end));
  if (!href) return null;
  return { node: { kind: "link", href, children: [{ kind: "text", text: href }] }, next: end };
}
function startsBlock(line) {
  return /^(#{1,6})\s+/.test(line) || /^\s*(?:`{3,}|~{3,})/.test(line) || /^\s*>\s?/.test(line) || /^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line);
}
function listMarker(line) {
  const match = /^(\s*)(?:([-*+])|(\d{1,3})[.)])\s+(.*)$/.exec(line);
  if (!match) return null;
  return { ordered: match[3] !== void 0, indent: match[1].length, number: Number(match[3]), text: match[4] };
}
function parseReleaseMarkdown(source, asWritten = false) {
  const inline = (part) => parseInline(part, 0, scanBudgetFor(part, asWritten));
  const tidy = (part) => asWritten ? part.trimEnd() : part.trim();
  const text = source.length > MAX_SOURCE_CHARS ? source.slice(0, MAX_SOURCE_CHARS) : source;
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const blocks = [];
  let index = 0;
  const atLimit = () => blocks.length >= MAX_BLOCKS;
  while (index < lines.length && !atLimit()) {
    const line = lines[index];
    if (!line.trim()) {
      index += 1;
      continue;
    }
    const fence = /^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_+-]{0,20})\s*$/.exec(line);
    if (fence) {
      const token = fence[1][0].repeat(3);
      const body = [];
      index += 1;
      while (index < lines.length && !lines[index].trimStart().startsWith(token)) {
        body.push(lines[index]);
        index += 1;
      }
      if (index < lines.length) index += 1;
      blocks.push({ kind: "code", language: fence[2] || null, text: body.join("\n") });
      continue;
    }
    if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      blocks.push({ kind: "rule" });
      index += 1;
      continue;
    }
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      const level = Math.min(3, heading[1].length);
      blocks.push({ kind: "heading", level, children: inline(heading[2].trim()) });
      index += 1;
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      const quoted = [];
      while (index < lines.length && /^\s*>\s?/.test(lines[index])) {
        quoted.push(lines[index].replace(/^\s*>\s?/, ""));
        index += 1;
      }
      blocks.push({ kind: "quote", children: inline(tidy(quoted.join("\n"))) });
      continue;
    }
    const marker = listMarker(line);
    if (marker) {
      const result = readList(lines, index, asWritten);
      blocks.push(result.block);
      index = result.next;
      continue;
    }
    if (startsTable(lines, index)) {
      const table = readTable(lines, index, (row) => startsBlock(row) || !!listMarker(row));
      blocks.push({ kind: "table", header: table.header.map(inline), rows: table.rows.map((row) => row.map(inline)) });
      index = table.next;
      continue;
    }
    const paragraph = [tidy(lines[index])];
    index += 1;
    while (index < lines.length && lines[index].trim() && !listMarker(lines[index]) && !startsBlock(lines[index]) && !startsTable(lines, index)) {
      paragraph.push(tidy(lines[index]));
      index += 1;
    }
    blocks.push({ kind: "paragraph", children: inline(paragraph.join("\n")) });
  }
  return blocks;
}
function readList(lines, start, asWritten, depth = 0) {
  const first = listMarker(lines[start]);
  const ordered = first ? first.ordered : false;
  const baseIndent = first ? first.indent : 0;
  const items = [];
  let index = start;
  while (index < lines.length && items.length < MAX_LIST_ITEMS) {
    const line = lines[index];
    if (!line.trim()) {
      const next = lines[index + 1];
      if (!next || !listMarker(next)) break;
      index += 1;
      continue;
    }
    const marker = listMarker(line);
    if (!marker || marker.indent < baseIndent || marker.ordered !== ordered) break;
    if (marker.indent > baseIndent) {
      const parent = items[items.length - 1];
      const nested = readList(lines, index, asWritten, depth + 1);
      if (parent && nested.block.kind === "list") {
        parent.items.push(...nested.block.items);
        if (parent.items.length > MAX_LIST_ITEMS) parent.items.length = MAX_LIST_ITEMS;
      } else if (nested.block.kind === "list") {
        items.push(...nested.block.items);
        if (items.length > MAX_LIST_ITEMS) items.length = MAX_LIST_ITEMS;
      }
      index = nested.next;
      continue;
    }
    const lead = [marker.text];
    index += 1;
    while (index < lines.length && lines[index].trim() && !listMarker(lines[index]) && !startsBlock(lines[index]) && !startsTable(lines, index)) {
      const own = Math.min(line.length - marker.text.length, lines[index].search(/\S/));
      lead.push(asWritten ? lines[index].slice(own).trimEnd() : lines[index].trim());
      index += 1;
    }
    const text = lead.join("\n");
    items.push({ children: parseInline(text, 0, scanBudgetFor(text, asWritten)), items: [], ...asWritten && ordered ? { number: marker.number } : {} });
  }
  if (depth + 1 >= MAX_LIST_DEPTH) {
    const flattened = [];
    const collect = (source) => {
      for (const item of source) {
        if (flattened.length >= MAX_LIST_ITEMS) return;
        flattened.push({ ...item, items: [] });
        collect(item.items);
      }
    };
    collect(items);
    return { block: { kind: "list", ordered, items: flattened }, next: index };
  }
  return { block: { kind: "list", ordered, items }, next: index };
}
function parseReleaseInline(source) {
  return parseInline(source.slice(0, MAX_SOURCE_CHARS).replace(/\r\n?/g, "\n").trim());
}
const AsWritten = reactExports.createContext(false);
function ReleaseLink({ node }) {
  const showAddress = reactExports.useContext(AsWritten);
  const [only] = node.children;
  const named = node.children.length !== 1 || only.kind !== "text" || only.text !== node.href;
  const shown = showAddress ? [{ kind: "text", text: node.href }] : node.children;
  const link = /* @__PURE__ */ jsxRuntimeExports.jsx(
    "a",
    {
      href: node.href,
      target: "_blank",
      rel: "noopener noreferrer",
      className: "rounded-sm font-medium text-brand-blue underline decoration-brand-blue/35 underline-offset-[3px] transition-colors duration-150 hover:decoration-brand-blue focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/30 motion-reduce:transition-none",
      children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: shown })
    }
  );
  return showAddress && named ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: node.children }),
    " (",
    link,
    ")"
  ] }) : link;
}
function InlineNodes({ nodes }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx(jsxRuntimeExports.Fragment, { children: nodes.map((node, position) => {
    const key = `${node.kind}-${position}`;
    switch (node.kind) {
      case "text":
        return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: node.text }, key);
      case "break":
        return /* @__PURE__ */ jsxRuntimeExports.jsx("br", {}, key);
      case "code":
        return /* @__PURE__ */ jsxRuntimeExports.jsx(
          "code",
          {
            className: "rounded-md bg-brand-dark/[0.06] px-1.5 py-0.5 font-mono text-[0.85em] text-brand-dark",
            children: node.text
          },
          key
        );
      case "strong":
        return /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold text-brand-dark", children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: node.children }) }, key);
      case "emphasis":
        return /* @__PURE__ */ jsxRuntimeExports.jsx("em", { children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: node.children }) }, key);
      case "link":
        return /* @__PURE__ */ jsxRuntimeExports.jsx(ReleaseLink, { node }, key);
    }
  }) });
}
function ListItems({ items, depth }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx(jsxRuntimeExports.Fragment, { children: items.map((item, position) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { value: item.number, className: "pl-1 marker:text-brand-blue/45", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: item.children }),
    item.items.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsx(NestedItems, { items: item.items, depth: depth + 1 })
  ] }, position)) });
}
function NestedItems({ items, depth }) {
  const list = /* @__PURE__ */ jsxRuntimeExports.jsx(ListItems, { items, depth });
  if (items[0].number !== void 0) return /* @__PURE__ */ jsxRuntimeExports.jsx("ol", { className: "mt-1.5 list-decimal space-y-1.5 pl-5", children: list });
  return /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-1.5 list-[circle] space-y-1.5 pl-5", children: list });
}
function CodeBlock({ block }) {
  const [copied, setCopied] = reactExports.useState(false);
  const copy = reactExports.useCallback(() => {
    void navigator.clipboard?.writeText(block.text).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }).catch(() => {
    });
  }, [block.text]);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "group/code relative my-4 overflow-hidden rounded-xl bg-brand-dark", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("pre", { className: "overflow-x-auto px-4 py-3.5 pr-14 font-mono text-[13px] leading-6 text-white/90", children: /* @__PURE__ */ jsxRuntimeExports.jsx("code", { children: block.text }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        type: "button",
        onClick: copy,
        className: "absolute right-2 top-2 flex size-9 items-center justify-center rounded-lg text-white/55 opacity-0 transition-opacity duration-150 hover:bg-white/10 hover:text-white focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/40 group-hover/code:opacity-100 motion-reduce:transition-none",
        "aria-label": copied ? "Copied" : "Copy this command",
        children: copied ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheck, { className: "size-4 text-white", "aria-hidden": "true" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniClipboard, { className: "size-4", "aria-hidden": "true" })
      }
    )
  ] });
}
const HEADING_CLASS = {
  1: "mt-7 text-[15px] font-semibold tracking-[-0.01em] text-brand-dark first:mt-0",
  2: "mt-6 text-sm font-semibold tracking-[-0.01em] text-brand-dark first:mt-0",
  3: "mt-5 text-sm font-semibold text-brand-dark/80 first:mt-0"
};
function Table({ block }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { role: "region", "aria-label": "Table", tabIndex: 0, className: "my-4 overflow-x-auto rounded-sm", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("table", { className: "w-full border-collapse text-left text-sm leading-6 text-brand-dark/80", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("thead", { children: /* @__PURE__ */ jsxRuntimeExports.jsx("tr", { className: "border-b border-brand-dark/20", children: block.header.map((cell, position) => /* @__PURE__ */ jsxRuntimeExports.jsx("th", { scope: "col", className: "min-w-20 py-2 pr-4 align-bottom font-semibold text-brand-dark", children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: cell }) }, position)) }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("tbody", { children: block.rows.map((row, position) => /* @__PURE__ */ jsxRuntimeExports.jsx("tr", { className: "border-b border-brand-dark/10", children: row.map((cell, column) => /* @__PURE__ */ jsxRuntimeExports.jsx("td", { className: "min-w-20 py-2 pr-4 align-top", children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: cell }) }, column)) }, position)) })
  ] }) });
}
function Block({ block }) {
  switch (block.kind) {
    case "heading": {
      const Tag = block.level === 1 ? "h4" : block.level === 2 ? "h5" : "h6";
      return /* @__PURE__ */ jsxRuntimeExports.jsx(Tag, { className: `mb-2 ${HEADING_CLASS[block.level]}`, children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: block.children }) });
    }
    case "paragraph":
      return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "my-3 text-sm leading-6 text-brand-dark/80 first:mt-0", children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: block.children }) });
    case "quote":
      return /* @__PURE__ */ jsxRuntimeExports.jsx("blockquote", { className: "my-4 border-l border-brand-blue/40 pl-4 text-sm italic leading-6 text-brand-dark/75", children: /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes: block.children }) });
    case "list":
      return block.ordered ? /* @__PURE__ */ jsxRuntimeExports.jsx("ol", { className: "my-3 list-decimal space-y-1.5 pl-5 text-sm leading-6 text-brand-dark/80", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ListItems, { items: block.items, depth: 0 }) }) : /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "my-3 list-disc space-y-1.5 pl-5 text-sm leading-6 text-brand-dark/80", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ListItems, { items: block.items, depth: 0 }) });
    case "code":
      return /* @__PURE__ */ jsxRuntimeExports.jsx(CodeBlock, { block });
    case "table":
      return /* @__PURE__ */ jsxRuntimeExports.jsx(Table, { block });
    case "rule":
      return /* @__PURE__ */ jsxRuntimeExports.jsx("hr", { className: "my-5 border-brand-dark/10" });
  }
}
function ReleaseNotes({ source, asWritten = false }) {
  const blocks = reactExports.useMemo(() => parseReleaseMarkdown(source, asWritten), [source, asWritten]);
  if (blocks.length === 0) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx(AsWritten.Provider, { value: asWritten, children: /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: asWritten ? "max-w-[68ch] whitespace-pre-wrap" : "max-w-[68ch]", children: blocks.map((block, position) => /* @__PURE__ */ jsxRuntimeExports.jsx(Block, { block }, `${block.kind}-${position}`)) }) });
}
function ReleaseInlineText({ source }) {
  const nodes = reactExports.useMemo(() => parseReleaseInline(source), [source]);
  return /* @__PURE__ */ jsxRuntimeExports.jsx(InlineNodes, { nodes });
}
export {
  ReleaseNotes as R,
  ReleaseInlineText as a
};
