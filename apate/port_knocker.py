"""Port knocker — TCP connection attempts that mimic recon scanning."""

from __future__ import annotations

import asyncio
import ipaddress
import random
from typing import Any, Callable, Coroutine

from rich.console import Console

from .config import Config

console = Console()

# RFC 5737 documentation/test ranges — non-routable, safe for development
_DOCUMENTATION_RANGES = {
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
}


def _expand_ranges(range_strs: list[str]) -> list[str]:
    """Expand CIDR ranges to individual IP addresses."""
    ips: list[str] = []
    for r in range_strs:
        try:
            net = ipaddress.ip_network(r, strict=False)
            if net.prefixlen == 32:
                ips.append(str(net.network_address))
            else:
                ips.extend(str(ip) for ip in net.hosts())
        except ValueError:
            pass  # Skip invalid entries
    return ips


def _warn_documentation_ranges(range_strs: list[str]) -> None:
    """Warn if config uses RFC 5737 documentation ranges (non-routable)."""
    doc_found = False
    for r in range_strs:
        try:
            net = ipaddress.ip_network(r, strict=False)
            if net in _DOCUMENTATION_RANGES:
                doc_found = True
                break
        except ValueError:
            continue

    if doc_found:
        console.print(
            "[bold yellow]WARNING:[/] Port knocker is using RFC 5737 documentation "
            "ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). "
            "These are non-routable — replace with real IP ranges for actual "
            "abuse inflation."
        )


async def port_knocker_loop(
    config: Config,
    log: Callable[..., Coroutine[None, None, None]],
    stop_event: asyncio.Event,
) -> None:
    """Open TCP connections to random (IP, port) pairs without sending data."""
    pk = config.port_knocker

    _warn_documentation_ranges(pk.target_ranges)

    ips = _expand_ranges(pk.target_ranges)
    if not ips:
        console.print("[red]Port knocker: no valid target IPs from target_ranges.[/]")
        return

    random.shuffle(ips)
    delay = 60.0 / pk.knocks_per_minute

    console.print(
        f"[dim]Port knocker: {pk.knocks_per_minute} knocks/min, "
        f"{len(ips)} IPs, "
        f"{len(pk.ports)} ports[/]"
    )

    while not stop_event.is_set():
        ip = random.choice(ips)
        port = random.choice(pk.ports)

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=pk.connect_timeout_seconds,
            )
            writer.close()
            await writer.wait_closed()
            await log("port_knocked", source=f"{ip}:{port}", status="connected")
        except asyncio.TimeoutError:
            await log("port_knocked", source=f"{ip}:{port}", status="timeout")
        except OSError:
            await log("port_knocked", source=f"{ip}:{port}", status="refused")
        except Exception as e:
            await log("port_knocked", source=f"{ip}:{port}", status=f"error: {e}")

        await asyncio.sleep(delay)
