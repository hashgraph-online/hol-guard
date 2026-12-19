"""Regression cases for independent, redacted disposable observations."""

import asyncio
import json
import shutil
from unittest.mock import AsyncMock, Mock

import pytest

from scripts import scanner_disposable as worker
from tests.scanner_release_fixtures import _MANIFEST, _source
from tests.test_scanner_disposable import _IMAGE, _SERVER

_COUNTERS = {
    "scratchEvents": 6,
    "probeClosed": True,
    "unexpectedScratchActivity": False,
    "loopbackRxBytes": 0,
    "loopbackTxBytes": 0,
    "peakTasks": 3,
    "sampledProcesses": 1,
}


@pytest.mark.parametrize(
    "change",
    [
        {"scratchEvents": 2049},
        {"scratchEvents": True},
        {"loopbackTxBytes": -1},
        {"loopbackRxBytes": 2**64},
        {"unexpectedScratchActivity": "no"},
        {"probeClosed": 1},
        {"sampledProcesses": -1},
        {"peakTasks": 2},
        {"peakTasks": 17},
        {"path": "private"},
    ],
)
def test_counter_validation(change):
    with pytest.raises(ValueError):
        worker._observer.parse_observations(json.dumps(_COUNTERS | change).encode())


def test_missing_task_peak_is_not_zero():
    values = _COUNTERS | {"peakTasks": None}
    assert worker._observer.parse_observations(json.dumps(values).encode()) == values


def test_observer_must_be_ready_before_launch():
    async def check():
        process = Mock()
        process.stdout.readline = AsyncMock(return_value=b"failed\\n")
        stop = AsyncMock()
        with pytest.raises(RuntimeError):
            async with worker._observer.observe("container", AsyncMock(return_value=process), stop, AsyncMock()):
                pytest.fail("started without a watch")
        stop.assert_awaited_once_with(process)

    asyncio.run(check())


@pytest.mark.skipif(not _IMAGE, reason="requires an explicitly pinned local image")
@pytest.mark.parametrize(
    "action,code,reason",
    [
        ("pass", 0, "baseline"),
        (
            "import subprocess;"
            "subprocess.run(['/usr/local/bin/python3','-ISc','import time;time.sleep(0.3)'],check=True)",
            1,
            "child",
        ),
        ("p=Path('private-name');p.touch();p.unlink()", 1, "scratch"),
        ("path.write_text(args['content'])", 1, "scratch"),
        (
            "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
            "s.bind(('localhost',0));s.sendto(b'private',s.getsockname());s.close()",
            1,
            "loopback",
        ),
        ("for i in range(1100): Path('private').touch();Path('private').unlink()", 2, "overflow"),
    ],
)
def test_observation_with_real_server(tmp_path, capsys, action, code, reason):
    root = tmp_path / "scan"
    root.mkdir()
    script = _SERVER.replace("path.write_text(args['content'])", "path.write_text(args['content'])\n" + action)
    revision, source = _source(root, {"tools": ["write_file"], "write": True}, script=script)
    commit = tmp_path / "commit"
    commit.write_text(source.commit)
    launch = tmp_path / "launch"
    shutil.copytree(root, launch)
    actual = worker.main(
        [
            "--scan",
            str(root),
            "--launch",
            str(launch),
            "--commit-body",
            str(commit),
            "--revision",
            revision,
            "--manifest",
            _MANIFEST,
            "--image",
            _IMAGE,
            "--allow-disposable-write",
        ]
    )
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    result = json.loads(output.out)
    assert actual == code, result.get("unavailableAt")
    if reason == "overflow":
        assert result.keys() == {"outcome", "comparison", "unavailableAt"}
        assert result["outcome"] == "unavailable" and result["unavailableAt"] == "observer"
        assert result["comparison"]["status"] == "unknown"
        assert set(result["comparison"]["effects"].values()) == {"unobserved"}
        return
    assert result["outcome"] == "verified"
    assert "evidenceSha256" in result
    counters = result["observations"]
    assert counters.keys() == _COUNTERS.keys()
    assert (counters["sampledProcesses"] > 1) is (reason == "child")
    assert counters["scratchEvents"] >= 6 and counters["probeClosed"]
    assert counters["unexpectedScratchActivity"] is (reason == "scratch")
    assert (counters["loopbackTxBytes"] > 0) is (reason == "loopback")
    assert (counters["loopbackRxBytes"] > 0) is (reason == "loopback")
