"""Captcha/block detection monitor — continuously probes targets for blocking."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from typing import Any, Callable, Coroutine

import httpx
from rich.console import Console

from .aggressor import detect_captcha
from .config import Config, ProbeTarget

console = Console()

# In-memory history: last N probes per target
ProbeHistory = defaultdict[str, list[dict[str, Any]]]
_MAX_HISTORY = 100


async def monitor_loop(
    config: Config,
    log: Callable[..., Coroutine[None, None, None]],
    stop_event: asyncio.Event,
) -> None:
    """Continuously probe target URLs for captcha/block detection."""
    mon = config.monitor

    if not mon.probe_targets:
        console.print("[yellow]Monitor: no probe targets configured.[/]")
        return

    history: ProbeHistory = defaultdict(list)

    console.print(
        f"[dim]Monitor: {len(mon.probe_targets)} probe targets, "
        f"interval={mon.probe_interval_seconds}s[/]"
    )

    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0), follow_redirects=True) as client:
        while not stop_event.is_set():
            for pt in mon.probe_targets:
                if stop_event.is_set():
                    break
                await _probe_target(client, pt, log, history)
            # Sleep in 1s increments so we respond to stop_event promptly
            for _ in range(int(mon.probe_interval_seconds)):
                if stop_event.is_set():
                    return
                await asyncio.sleep(1)


async def _probe_target(
    client: httpx.AsyncClient,
    target: ProbeTarget,
    log: Callable[..., Coroutine[None, None, None]],
    history: ProbeHistory,
) -> None:
    """Probe a single target URL and record the result."""
    t0 = time.monotonic()
    try:
        resp = await client.get(target.url)
        latency_ms = round((time.monotonic() - t0) * 1000)
        captcha_type = detect_captcha(resp)
        body_snippet = (resp.text or "")[:200]

        # Check if content matches expectations
        expected_ok = (
            resp.status_code == target.expected_status
            and (not target.expected_content or target.expected_content.lower() in (resp.text or "").lower())
        )

        entry = {
            "timestamp": time.time(),
            "status": resp.status_code,
            "captcha_type": captcha_type,
            "latency_ms": latency_ms,
            "expected_ok": expected_ok,
        }

        await log(
            "captcha_detected" if captcha_type else "probe_ok",
            source=target.url,
            status=resp.status_code,
            captcha_type=captcha_type,
            latency_ms=latency_ms,
            expected_ok=expected_ok,
            response_snippet=body_snippet,
        )

        if captcha_type:
            console.print(
                f"[bold red]CAPTCHA/BLOCK DETECTED[/] on {target.url} "
                f"→ {captcha_type} ({resp.status_code}, {latency_ms}ms)"
            )
        elif not expected_ok:
            console.print(
                f"[yellow]ANOMALY[/] {target.url} → "
                f"status={resp.status_code} (expected {target.expected_status})"
            )

    except httpx.TimeoutException:
        latency_ms = round((time.monotonic() - t0) * 1000)
        entry = {
            "timestamp": time.time(),
            "status": None,
            "captcha_type": "timeout",
            "latency_ms": latency_ms,
            "expected_ok": False,
        }
        await log("probe_timeout", source=target.url, latency_ms=latency_ms)
        console.print(f"[red]TIMEOUT[/] {target.url} ({latency_ms}ms)")

    except Exception as e:
        entry = {
            "timestamp": time.time(),
            "status": None,
            "captcha_type": f"error: {e}",
            "latency_ms": round((time.monotonic() - t0) * 1000),
            "expected_ok": False,
        }
        await log("probe_error", source=target.url, error=str(e))

    # Store in rolling history
    hist = history[target.url]
    hist.append(entry)
    if len(hist) > _MAX_HISTORY:
        history[target.url] = hist[-_MAX_HISTORY:]
