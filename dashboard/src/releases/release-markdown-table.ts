/** More columns than this is not a table anyone could read, so it stays text. */
const MAX_COLUMNS = 20;
/** Rows past this stay on the page as plain text. */
const MAX_ROWS = 500;

/** The cells of one row. `\|` is a bar inside a cell, not the edge of one. */
function readCells(line: string): string[] {
  const row = line.trim();
  const cells: string[] = [];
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

/** Whether a table starts here: a row of names with a row of dashes under it. */
export function startsTable(lines: readonly string[], start: number): boolean {
  const rule = lines[start + 1];
  if (!lines[start].includes("|") || !rule?.includes("|") || !/^[\s|:-]+$/.test(rule)) return false;
  const columns = readCells(rule);
  return columns.length > 0 && columns.length <= MAX_COLUMNS && columns.every((cell) => /^:?-+:?$/.test(cell)) &&
    readCells(lines[start]).length === columns.length;
}

/**
 * The table at `start`, as the text of each cell. A row with too many cells
 * keeps the extra ones in its last column rather than losing them, and a short
 * one is filled out. A line that `endsTable` starts something else.
 */
export function readTable(
  lines: readonly string[],
  start: number,
  endsTable: (line: string) => boolean,
): { header: string[]; rows: string[][]; next: number } {
  const header = readCells(lines[start]);
  const rows: string[][] = [];
  let next = start + 2;
  while (next < lines.length && rows.length < MAX_ROWS && lines[next].includes("|") && !endsTable(lines[next])) {
    const cells = readCells(lines[next]);
    const last = header.length - 1;
    rows.push(header.map((_, column) => (column < last ? cells[column] ?? "" : cells.slice(last).join(" | "))));
    next += 1;
  }
  return { header, rows, next };
}
