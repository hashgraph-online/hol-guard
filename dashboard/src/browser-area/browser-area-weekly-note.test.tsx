import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeWeeklyNote, weeklyNoteLines } from "./browser-area-weekly-note";
import { WeeklyNoteCard } from "./browser-area-weekly-note-section";

const row = { from_unix: 1_800_000_000, to_unix: 1_800_604_800, held: 2, asked: 1, made_safe: 0 };
const read = normalizeWeeklyNote({ on: true, note: { ...row, page: "planted-value" } });
assert.ok(read.note);
assert.deepEqual(weeklyNoteLines(read.note), ["Stopped 2 steps.", "Asked you once."]);
assert.deepEqual(weeklyNoteLines({ ...read.note, held: 1, asked: 3, madeSafe: 1 }), [
  "Stopped 1 step.",
  "Asked you 3 times.",
  "Made 1 step safe without asking.",
]);
assert.throws(() => normalizeWeeklyNote({}));
assert.throws(() => normalizeWeeklyNote({ on: true, note: { ...row, held: "2" } }));

const render = (props: Partial<Parameters<typeof WeeklyNoteCard>[0]>) =>
  renderToStaticMarkup(
    createElement(WeeklyNoteCard, { read, busy: false, failed: false, announcement: "", onSeen: () => {}, onTurn: () => {}, ...props }),
  );
const markup = render({});
assert.match(markup, /Your week in the browser/);
assert.match(markup, /Turn off the weekly note/);
assert.doesNotMatch(markup, /planted-value/);
assert.doesNotMatch(render({ read: { on: true, note: null } }), /button|week in the browser/, "a week without news shows nothing");
assert.match(render({ read: { on: false, note: null } }), /Turn on the weekly note/);
assert.equal(render({ read: null }), "", "a Core without the route shows nothing");
assert.match(render({ failed: true }), /role="alert"/);
