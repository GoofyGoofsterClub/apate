"""WAF trigger — sends malicious-looking payloads to trigger WAF rules."""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any, Callable, Coroutine

import httpx
from rich.console import Console

from .aggressor import detect_captcha
from .config import Config

console = Console()

# ---------------------------------------------------------------------------
# Payload library
# ---------------------------------------------------------------------------

PAYLOADS: dict[str, list[str]] = {
    "sqli": [
        "?id=1' OR '1'='1",
        "?id=1 UNION SELECT 1,2,3--",
        "?q='; DROP TABLE users;--",
        "?id=1 AND 1=1",
    ],
    "xss": [
        "?q=<script>alert(1)</script>",
        "?q=<img src=x onerror=alert(1)>",
        "?q=javascript:alert(1)",
    ],
    "path_traversal": [
        "/../../../etc/passwd",
        "/..%2F..%2F..%2Fetc/passwd",
        "/....//....//....//etc/passwd",
    ],
    "cmd_injection": [
        "?cmd=; ls -la",
        "?exec=|whoami",
        "?q=$(cat /etc/passwd)",
    ],
    "scanner_paths": [
        "/wp-admin/",
        "/phpmyadmin/",
        "/.env",
        "/.git/config",
        "/admin/",
        "/config.php.bak",
        "/wp-login.php",
        "/administrator/",
        "/backup.zip",
        "/sql.dump",
    ],
}


# ---------------------------------------------------------------------------
# WAF trigger loop
# ---------------------------------------------------------------------------


async def waf_trigger_loop(
    config: Config,
    log: Callable[..., Coroutine[None, None, None]],
    stop_event: asyncio.Event,
) -> None:
    """Send WAF-triggering payloads until stop_event is set."""
    wt = config.waf_trigger

    if not wt.targets:
        console.print("[yellow]WAF trigger: no targets configured.[/]")
        return

    # Build payload list from configured categories
    payloads: list[str] = []
    for cat in wt.payload_categories:
        if cat in PAYLOADS:
            payloads.extend(PAYLOADS[cat])

    if not payloads:
        console.print("[yellow]WAF trigger: no payloads for configured categories.[/]")
        return

    delay = 60.0 / wt.requests_per_minute

    console.print(
        f"[dim]WAF trigger: {wt.requests_per_minute} req/min, "
        f"{len(wt.targets)} targets, "
        f"{len(payloads)} payloads[/]"
    )

    async with httpx.AsyncClient(timeout=httpx.Timeout(5.0), follow_redirects=False) as client:
        payload_idx = 0
        target_idx = 0

        while not stop_event.is_set():
            target = wt.targets[target_idx % len(wt.targets)]
            payload = payloads[payload_idx % len(payloads)]
            target_idx += 1
            payload_idx += 1

            url = target.rstrip("/") + payload

            t0 = time.monotonic()
            try:
                resp = await client.get(url)
                latency_ms = round((time.monotonic() - t0) * 1000)
                captcha_type = detect_captcha(resp)

                await log(
                    "waf_triggered",
                    source=url,
                    status=resp.status_code,
                    captcha_type=captcha_type,
                    latency_ms=latency_ms,
                )

                if captcha_type or resp.status_code in (403, 406):
                    console.print(
                        f"[yellow]WAF HIT[/] {url[:80]} → "
                        f"{resp.status_code} {captcha_type or ''}"
                    )

            except httpx.TimeoutException:
                await log("waf_timeout", source=url)
            except Exception as e:
                await log("waf_error", source=url, error=str(e))

            await asyncio.sleep(delay)
