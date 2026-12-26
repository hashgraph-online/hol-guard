"""The security timer runs while the publication refresh is still waiting."""

from __future__ import annotations

import threading

import pytest

from codex_plugin_scanner.guard.catalog_delivery import active_security, current_refresh
from tests.current_publication_support import periodic
from tests.current_publication_support import publication as publication

# The shared fixture needs the compiled runtime. Naming that here lets the
# change planner see it when only this file changes.
pytestmark = pytest.mark.usefixtures("native_hook_force")


def test_security_timer_does_not_wait_for_browsing_refresh(publication, monkeypatch):
    state = publication
    entered, release, observed = threading.Event(), threading.Event(), threading.Event()

    def slow(store):
        entered.set()
        assert release.wait(10)
        raise OSError("incomplete metadata")

    monkeypatch.setattr(current_refresh, "refresh", slow)
    monkeypatch.setattr(active_security, "observe", lambda store: observed.set())
    # Call the real timer but inspect before joining its metadata worker.
    thread = threading.Thread(target=periodic, args=(state,))
    thread.start()
    try:
        assert entered.wait(5) and observed.wait(5)
    finally:
        release.set()
        thread.join(15)
    assert not thread.is_alive()
