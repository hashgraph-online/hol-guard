import { HiMiniCursorArrowRays, HiMiniDocumentArrowDown, HiMiniDocumentArrowUp, HiMiniLockClosed, HiMiniPencilSquare } from "react-icons/hi2";
import type { GuardBrowserCardV1 } from "../guard-types";
import { browserInputSummary } from "../mcp-call/browser-card";
import { escapeBidi } from "../mcp-call/mcp-input";
import { CardRow, Flag } from "./browser-call-parts";
import type { BrowserFiles } from "./browser-files";

const INPUT_LABELS = { text: "Types", key: "Presses", file: "Sends", script: "Runs", instruction: "Instruction" } as const;
const FILE_LABELS = { sends: "Sends", saves: "Saves to" } as const;

function maskedInputNote(kind: keyof typeof INPUT_LABELS): string {
  if (kind === "script") return "Values that look like keys are hidden in the code below.";
  if (kind === "instruction") return "Guard does not show this instruction.";
  return "Guard does not show what it types here.";
}

/**
 * The element the step acts on and what it enters there. Core's card never
 * carries typed text, so this shows the kind and length of the input only.
 * An upload or download names its files, read from the live request.
 */
export function BrowserInputPreview({
  card,
  files = null,
  instruction = null,
}: {
  card: GuardBrowserCardV1;
  files?: BrowserFiles | null;
  instruction?: string | null;
}) {
  const { element_preview: element, input_kind: kind, input_masked: masked } = card.detail;
  const shown = masked ? null : instruction;
  const summary = files === null ? (shown ?? browserInputSummary(card)) : null;
  if (element === null && summary === null && files === null) return null;
  return (
    <>
      {element !== null && (
        <CardRow icon={HiMiniCursorArrowRays} label="On">
          <span className="break-words text-brand-dark">{element}</span>
        </CardRow>
      )}
      {files !== null && <BrowserFileRow files={files} />}
      {kind !== null && summary !== null && (
        <CardRow icon={masked ? HiMiniLockClosed : HiMiniPencilSquare} label={INPUT_LABELS[kind]}>
          <span className={shown === null ? "text-brand-dark" : "whitespace-pre-line break-words text-brand-dark"}>{summary}</span>
          {masked && (
            <span className="mt-0.5 text-xs text-muted-foreground">
              {maskedInputNote(kind)}
            </span>
          )}
        </CardRow>
      )}
    </>
  );
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} ${size === 1 ? "byte" : "bytes"}`;
  const units = ["KB", "MB", "GB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

/** The warning for strict files past the listed ones. Guard's own count also covers files outside the workspace. */
function moreSensitiveText(files: BrowserFiles): string {
  const one = files.moreSensitive === 1;
  if (files.core) {
    const subject = one ? "One of them is" : `${files.moreSensitive} of them are`;
    return `${subject} a key or sign-in file, or outside the workspace`;
  }
  const subject = one ? "One of them looks" : `${files.moreSensitive} of them look`;
  return `${subject} like a key or sign-in file`;
}

function BrowserFileRow({ files }: { files: BrowserFiles }) {
  const icon = files.direction === "sends" ? HiMiniDocumentArrowUp : HiMiniDocumentArrowDown;
  return (
    <CardRow icon={icon} label={FILE_LABELS[files.direction]}>
      <ul className="flex min-w-0 flex-col gap-1" data-browser-files={files.direction}>
        {files.files.map((file, index) => (
          <li key={`${index}:${file.name}`} className="min-w-0">
            <span className="break-all font-mono text-[13px] font-semibold text-brand-dark">{escapeBidi(file.name)}</span>
            {file.folder !== null && (
              <span className="block break-all font-mono text-xs text-brand-dark/60">in {escapeBidi(file.folder)}</span>
            )}
            {typeof file.size === "number" && (
              <span className="block text-xs text-brand-dark/60" data-browser-file-size="">
                {formatBytes(file.size)}
              </span>
            )}
            {file.outside && files.direction === "sends" && (
              <span className="mt-1 block" data-browser-file-outside="">
                <Flag tone="danger">Outside the workspace</Flag>
              </span>
            )}
            {file.cut && (
              <span className="mt-1 block" data-browser-file-cut="">
                <Flag tone="attention">Path may be cut short. The real name may differ.</Flag>
              </span>
            )}
            {file.looksSensitive && files.direction === "sends" && (
              <span className="mt-1 block" data-browser-file-sensitive="">
                <Flag tone="danger">Looks like a key or sign-in file</Flag>
              </span>
            )}
          </li>
        ))}
        {files.more > 0 && (
          <li className="text-xs text-brand-dark/60">
            and {files.more} more {files.more === 1 ? "file" : "files"}
            {files.moreSensitive > 0 && files.direction === "sends" && (
              <span className="mt-1 block" data-browser-more-sensitive="">
                <Flag tone="danger">{moreSensitiveText(files)}</Flag>
              </span>
            )}
            {files.moreCut > 0 && (
              <span className="mt-1 block" data-browser-more-cut="">
                <Flag tone="attention">
                  {files.moreCut === 1 ? "One path" : `${files.moreCut} paths`} may be cut short, so the real name may differ
                </Flag>
              </span>
            )}
          </li>
        )}
      </ul>
    </CardRow>
  );
}
