import { useEffect, useRef, useState } from "react";
import { HiMiniCalendarDays } from "react-icons/hi2";

import { ACTION, Section } from "./browser-area-rows";
import { changeWeeklyNote, fetchWeeklyNote, weeklyNoteLines, type WeeklyNoteRead } from "./browser-area-weekly-note";

const day = (unix: number) => new Date(unix * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });

/** Shown only while there is something to say: a week with news, a change just made, or a note turned off. */
export function WeeklyNoteCard(props: {
  read: WeeklyNoteRead | null;
  busy: boolean;
  failed: boolean;
  announcement: string;
  onSeen: () => void;
  onTurn: (on: boolean) => void;
}) {
  const { read, busy } = props;
  if (read === null) return null;
  const status = (
    <p role="status" className={props.announcement === "" ? "sr-only" : "text-sm text-brand-dark/75"}>
      {props.announcement}
    </p>
  );
  const problem = props.failed ? (
    <p role="alert" className="text-sm font-medium text-brand-attention-text">
      Guard could not save that. Try again.
    </p>
  ) : null;
  if (!read.on) {
    return (
      <div className="flex flex-wrap items-center gap-3">
        <p className="text-sm text-brand-dark/75">The weekly note is off.</p>
        <button type="button" className={ACTION} disabled={busy} onClick={() => props.onTurn(true)}>
          Turn on the weekly note
        </button>
        {status}
        {problem}
      </div>
    );
  }
  if (read.note === null) return status;
  return (
    <Section
      id="browser-weekly-note"
      icon={HiMiniCalendarDays}
      title="Your week in the browser"
      summary={`${day(read.note.fromUnix)} to ${day(read.note.toUnix)}. Counted on this device.`}
    >
      <ul className="space-y-1 text-brand-dark">
        {weeklyNoteLines(read.note).map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={ACTION} disabled={busy} onClick={props.onSeen}>
          Close
        </button>
        <button type="button" className={ACTION} disabled={busy} onClick={() => props.onTurn(false)}>
          Turn off the weekly note
        </button>
      </div>
      {status}
      {problem}
    </Section>
  );
}

/** Loads the note itself. A note that cannot be read is left out, because nothing waits on it. */
export function WeeklyNoteSection(props: { revision: unknown }) {
  const [read, setRead] = useState<WeeklyNoteRead | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const generation = useRef(0);
  useEffect(() => {
    generation.current += 1;
    const started = generation.current;
    fetchWeeklyNote().then(
      (next) => {
        if (started === generation.current) setRead(next);
      },
      () => undefined,
    );
    return () => {
      generation.current += 1;
    };
  }, [props.revision]);
  const change = async (wanted: Parameters<typeof changeWeeklyNote>[0], done: string) => {
    generation.current += 1;
    setBusy(true);
    setFailed(false);
    try {
      const next = await changeWeeklyNote(wanted);
      // A read that began while the change was on its way holds the older answer.
      generation.current += 1;
      setRead(next);
      setAnnouncement(done);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };
  return (
    <WeeklyNoteCard
      read={read}
      busy={busy}
      failed={failed}
      announcement={announcement}
      onSeen={() => {
        // The week that is on the screen, not one that arrived since.
        if (read !== null && read.note !== null) void change({ seen: read.note.toUnix }, "Closed this week's note.");
      }}
      onTurn={(on) => void change({ on }, on ? "Guard writes a note after a week with news." : "")}
    />
  );
}
