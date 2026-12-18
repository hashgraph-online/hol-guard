"""Regenerate the Rust recovery schema from an empty Guard store."""

from __future__ import annotations

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from codex_plugin_scanner.guard.store import GuardStore

OUTPUT_DIR = Path(__file__).resolve().parents[1] / "rust/crates/guard-runtime/data/sqlite-recovery-schema"
MAX_PART_LINES = 500
FRESH_VALUES = {
    ("guard_devices", "installation_id"): (
        "lower(hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2) || "
        "substr('89ab', (random() & 3) + 1, 1) || substr(hex(randomblob(8)), 2))"
    ),
    **dict.fromkeys(
        (
            ("guard_devices", "created_at"),
            ("guard_devices", "updated_at"),
            ("schema_migrations", "applied_at"),
            ("sync_state", "updated_at"),
        ),
        "strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')",
    ),
}


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _seed_value(connection: sqlite3.Connection, table: str, column: str, value: object) -> str:
    expression = FRESH_VALUES.get((table, column))
    if expression is not None:
        return expression
    return str(connection.execute("select quote(?)", (value,)).fetchone()[0])


def export_recovery_schema(connection: sqlite3.Connection) -> list[str]:
    objects = connection.execute(
        "select type, name, sql from sqlite_schema where substr(name, 1, 7) != 'sqlite_' order by rowid"
    ).fetchall()
    statements = [
        "-- Regenerate with scripts/generate_sqlite_recovery_schema.py",
        "pragma auto_vacuum=incremental;",
        "pragma foreign_keys=off;",
        "begin;",
    ]
    tables = [(name, sql) for kind, name, sql in objects if kind == "table"]
    statements.extend(f"{sql};" for _, sql in tables)
    for name, _ in tables:
        table = _identifier(name)
        cursor = connection.execute(f"select * from {table} order by rowid")
        columns = [field[0] for field in cursor.description]
        for row in cursor:
            literals = ", ".join(
                _seed_value(connection, name, column, value) for column, value in zip(columns, row, strict=True)
            )
            statements.append(f"insert into {table} values ({literals});")
    # Install triggers after inserting seed rows so the rows imported from the
    # original initialization do not cause their side effects a second time.
    statements.extend(f"{sql};" for kind, _, sql in objects if kind != "table")
    statements.append("commit;")
    parts: list[str] = []
    lines: list[str] = []
    for statement in statements:
        statement_lines = statement.splitlines()
        if len(statement_lines) > MAX_PART_LINES:
            raise ValueError("A single recovery schema statement exceeds the file line limit")
        if len(lines) + len(statement_lines) > MAX_PART_LINES:
            parts.append("\n".join(lines) + "\n")
            lines = []
        lines.extend(line if line.strip() else "" for line in statement_lines)
    parts.append("\n".join(lines) + "\n")
    return parts


def recovery_schema_files(parts: list[str]) -> dict[str, str]:
    outputs = {f"part-{index:02d}.sql": part for index, part in enumerate(parts, start=1)}
    includes = "".join(f'    include_str!("{name}"),\n' for name in outputs)
    outputs["include.rs"] = f"// Regenerate with scripts/generate_sqlite_recovery_schema.py\nconcat!(\n{includes})\n"
    return outputs


def read_recovery_schema_files() -> dict[str, str]:
    paths = [*OUTPUT_DIR.glob("part-*.sql"), OUTPUT_DIR / "include.rs"]
    return {path.name: path.read_bytes().decode("utf-8") for path in paths if path.is_file()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="guard-recovery-schema-") as directory:
        store = GuardStore(Path(directory), prime_policy_integrity=False)
        with store._stage_replacement_schema() as staged, closing(sqlite3.connect(staged)) as connection:  # pyright: ignore[reportPrivateUsage]
            parts = export_recovery_schema(connection)
    outputs = recovery_schema_files(parts)
    if args.check:
        if read_recovery_schema_files() != outputs:
            raise SystemExit("The native recovery schema differs from a fresh store. Regenerate it.")
    else:
        OUTPUT_DIR.mkdir(exist_ok=True)
        for name in read_recovery_schema_files().keys() - outputs.keys():
            (OUTPUT_DIR / name).unlink()
        for name, content in outputs.items():
            (OUTPUT_DIR / name).write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
