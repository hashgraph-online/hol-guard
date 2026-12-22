"""Scratch only: print where case time went and how the compared outputs differ."""

import difflib
import pstats
from pathlib import Path

out = Path("/private/tmp/gsr-out")
for guarded in sorted(out.glob("*.guarded")):
    host = guarded.with_suffix(".host")
    if not host.is_file():
        continue
    left, right = host.read_text(errors="replace"), guarded.read_text(errors="replace")
    if left != right:
        lines = list(difflib.unified_diff(left.splitlines(), right.splitlines(), "host", "guarded", lineterm="", n=0))
        print(f"== {guarded.stem}: {len(lines)} diff lines")
        print("\n".join(line[:160] for line in lines[:16]))

profiles = sorted(Path("/private/tmp/gsr-prof").glob("*.prof"))
for path in profiles:
    print("worker", path.with_suffix(".times").read_text())
total = pstats.Stats(str(profiles[0]))
for path in profiles[1:]:
    total.add(str(path))
total.strip_dirs()
print(f"== summed over {len(profiles)} workers")
total.sort_stats("cumulative").print_stats(60)
total.sort_stats("tottime").print_stats(20)
total.print_callers(r"\(sleep\)|acquire|\(run\)|communicate")
