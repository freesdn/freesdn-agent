"""A scan asked for while another runs waits its turn, then runs.

The scan manager refused a second scan with an empty list, and the task
executor reported that list as the scan's result. So the server recorded a
finished scan that found nothing for a network that was never scanned (lab,
2026-12-10: ten scans sent at once, seven "found nothing").
"""

import asyncio
import threading
import time

from freesdn_agent.scanners.base import ScanResult


class _SlowScanner:
    """Takes a moment per scan and records when each one ran."""

    def __init__(self):
        self.timeout = 0
        self.concurrency = 1
        self.spans: list[tuple[float, float]] = []
        self._guard = threading.Lock()

    def scan(self, targets, interface=None, progress_callback=None):
        start = time.monotonic()
        time.sleep(0.1)
        with self._guard:
            self.spans.append((start, time.monotonic()))
        yield ScanResult(ip_address=targets[0])


def test_a_second_scan_waits_for_the_first_and_then_runs(monkeypatch):
    from freesdn_agent.services import async_scan_manager as mod

    scanner = _SlowScanner()
    manager = mod.AsyncScanManager()
    monkeypatch.setattr(manager, "_get_scanners_for_job", lambda job: [scanner])

    def job(target):
        return mod.ScanJob(scan_type=mod.ScanType.QUICK, interfaces=["eth0"], targets=[target])

    async def both():
        return await asyncio.gather(
            manager.run_scan(job("10.0.0.1")), manager.run_scan(job("10.0.0.2"))
        )

    first, second = asyncio.run(both())

    assert [r.ip_address for r in first] == ["10.0.0.1"]
    assert [r.ip_address for r in second] == ["10.0.0.2"], "the second scan was refused"
    (_, first_end), (second_start, _) = sorted(scanner.spans)
    assert second_start >= first_end, "the two scans ran at the same time"
    assert not manager.is_scanning
