"""Scratch only: keep fixture command output and profile each case worker."""

from pathlib import Path


def sub(path: str, old: str, new: str) -> None:
    text = Path(path).read_text()
    assert text.count(old) == 1, (path, old)
    Path(path).write_text(text.replace(old, new))


sub(
    "ci/gauntlet/scripted_agent.py",
    "        diagnostic = _failure_diagnostic(status, output)\n",
    "        folded = output\n"
    "        for spelled in sorted(set(roots), key=len, reverse=True):\n"
    "            folded = folded.replace(spelled.encode(), b'{{fixture}}')\n"
    "        mode = 'guarded' if hooked else 'host'\n"
    "        Path(f'/private/tmp/gsr-out/{home.parent.name}.{index}.{mode}').write_bytes(folded)\n"
    "        diagnostic = _failure_diagnostic(status, output)\n",
)
sub(
    "ci/gauntlet/case_worker.py",
    "if __name__ == \"__main__\":\n    raise SystemExit(main())\n",
    "if __name__ == \"__main__\":\n"
    "    import cProfile\n\n"
    "    profile = cProfile.Profile()\n"
    "    begin, cpu = time.monotonic(), os.times()\n"
    "    profile.enable()\n"
    "    try:\n"
    "        status = main()\n"
    "    finally:\n"
    "        profile.disable()\n"
    "        end = os.times()\n"
    "        stem = f'/private/tmp/gsr-prof/{os.getpid()}'\n"
    "        profile.dump_stats(stem + '.prof')\n"
    "        Path(stem + '.times').write_text(\n"
    "            f'wall={time.monotonic() - begin:.1f} self_cpu={end.user + end.system - cpu.user - cpu.system:.1f} '\n"
    "            f'child_cpu={end.children_user + end.children_system - cpu.children_user - cpu.children_system:.1f}'\n"
    "        )\n"
    "    raise SystemExit(status)\n",
)
