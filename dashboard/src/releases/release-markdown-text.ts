import { parseReleaseMarkdown, type ReleaseInline } from "./release-markdown";

/** Plain text for a summary line, with the markup removed rather than shown. */
export function releaseMarkdownToText(source: string): string {
  const flatten = (nodes: readonly ReleaseInline[]): string =>
    nodes
      .map((node) => {
        switch (node.kind) {
          case "text":
          case "code":
            return node.text;
          case "break":
            return " ";
          default:
            return flatten(node.children);
        }
      })
      .join("");
  return parseReleaseMarkdown(source)
    .map((block) => {
      switch (block.kind) {
        case "heading":
        case "paragraph":
        case "quote":
          return flatten(block.children);
        case "list":
          return block.items.map((item) => flatten(item.children)).join(" ");
        case "code":
          return block.text;
        case "table":
          return [block.header, ...block.rows].flat().map(flatten).join(" ");
        case "rule":
          return "";
      }
    })
    .filter(Boolean)
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();
}
