"""HTTP aggression engine — inflates abuse scores via high-volume requests."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Coroutine

import httpx
from rich.console import Console

from .config import Config

console = Console()

# ---------------------------------------------------------------------------
# Captcha / block detection (shared with monitor)
# ---------------------------------------------------------------------------


def detect_captcha(response: httpx.Response) -> str | None:
    """Inspect a response for captcha, challenge, or block indicators.

    Returns a string label if detected, or None if the response appears normal.
    """
    status = response.status_code
    body_lower = response.text.lower() if response.text else ""
    headers_lower = {k.lower(): v for k, v in response.headers.items()}

    # Cloudflare challenge headers
    if status == 403 and any(h.startswith("cf-chl-") for h in headers_lower):
        return "cloudflare_challenge"

    # Generic 403 captcha/challenge
    if status == 403 and ("captcha" in body_lower or "challenge" in body_lower):
        return "generic_captcha"

    # Rate limiting
    if status == 429:
        return "rate_limited"

    # Cloudflare block
    if status == 503 and headers_lower.get("server") == "cloudflare":
        return "cloudflare_block"

    # reCAPTCHA
    if "recaptcha" in body_lower or "g-recaptcha" in body_lower:
        return "recaptcha"

    # hCaptcha
    if "h-captcha" in body_lower or "hcaptcha" in body_lower:
        return "hcaptcha"

    # Cloudflare Turnstile
    if "turnstile" in body_lower:
        return "cloudflare_turnstile"

    return None


# ---------------------------------------------------------------------------
# Aggression loop
# ---------------------------------------------------------------------------


async def aggressor_loop(
    config: Config,
    log: Callable[..., Coroutine[None, None, None]],
    stop_event: asyncio.Event,
) -> None:
    """Run HTTP aggression requests until stop_event is set."""
    agg = config.aggressor

    if not agg.targets:
        console.print("[yellow]Aggressor: no targets configured.[/]")
        return

    sem = asyncio.Semaphore(config.general.max_concurrency)
    rps = agg.requests_per_second
    delay = 1.0 / rps

    console.print(
        f"[dim]Aggressor: {rps} req/s, "
        f"{len(agg.targets)} targets, "
        f"concurrency={config.general.max_concurrency}[/]"
    )

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(5.0),
        "follow_redirects": True,
    }
    if agg.user_agent:
        client_kwargs["headers"] = {"User-Agent": agg.user_agent}

    target_idx = 0

    async with httpx.AsyncClient(**client_kwargs) as client:
        while not stop_event.is_set():
            target = agg.targets[target_idx % len(agg.targets)]
            target_idx += 1

            async with sem:
                t0 = time.monotonic()
                try:
                    resp = await client.get(target)
                    latency_ms = round((time.monotonic() - t0) * 1000)
                    captcha_type = detect_captcha(resp)

                    await log(
                        "aggression_sent",
                        source=target,
                        status=resp.status_code,
                        captcha_type=captcha_type,
                        latency_ms=latency_ms,
                    )

                    if captcha_type:
                        console.print(
                            f"[red]BLOCK[/] {target} → {captcha_type} "
                            f"({resp.status_code}, {latency_ms}ms)"
                        )

                except httpx.TimeoutException:
                    latency_ms = round((time.monotonic() - t0) * 1000)
                    await log(
                        "aggression_timeout",
                        source=target,
                        latency_ms=latency_ms,
                    )
                except Exception as e:
                    await log(
                        "aggression_error",
                        source=target,
                        error=str(e),
                    )

            await asyncio.sleep(delay)
