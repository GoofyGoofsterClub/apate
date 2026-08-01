"""IP reputation checker — AbuseIPDB and DNSBL queries."""

from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from .config import CheckerConfig


async def get_public_ip() -> str:
    """Determine the public IP of this host via external services."""
    urls = ["https://api.ipify.org", "https://ifconfig.me"]
    async with httpx.AsyncClient() as client:
        for url in urls:
            try:
                resp = await client.get(url, timeout=httpx.Timeout(5.0))
                resp.raise_for_status()
                return resp.text.strip()
            except Exception:
                continue
    raise RuntimeError("Could not determine public IP from any external service")


async def check_abuseipdb(ip: str, api_key: str) -> dict[str, Any]:
    """Query AbuseIPDB for an IP reputation report.

    Returns a dict with keys: abuseConfidenceScore, totalReports, lastReportedAt.
    On error, returns {"error": <message>}.
    """
    if not api_key:
        return {"error": "No API key configured"}

    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 30, "verbose": ""}
    headers = {"Key": api_key, "Accept": "application/json"}

    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(
                url, params=params, headers=headers, timeout=httpx.Timeout(10.0)
            )
            resp.raise_for_status()
            data = resp.json()["data"]
            return {
                "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
                "totalReports": data.get("totalReports", 0),
                "lastReportedAt": data.get("lastReportedAt"),
            }
        except httpx.HTTPStatusError as e:
            return {"error": f"HTTP {e.response.status_code}: {e.response.text[:200]}"}
        except Exception as e:
            return {"error": str(e)}


async def check_dnsbl(ip: str, zone: str) -> bool | None:
    """Check if an IP is listed in a DNSBL zone.

    Returns True if listed, False if not, None if indeterminate (timeout/error).
    """
    reversed_ip = ".".join(reversed(ip.split(".")))
    qname = f"{reversed_ip}.{zone}"

    try:
        answers = await dns.asyncresolver.resolve(qname, "A")
        # Any A record answer from a DNSBL means listed
        return bool(answers)
    except dns.resolver.NXDOMAIN:
        return False
    except dns.resolver.NoAnswer:
        return False
    except dns.exception.Timeout:
        return None
    except Exception:
        return None


async def check_all(ip: str, config: CheckerConfig) -> dict[str, Any]:
    """Run all reputation checks (AbuseIPDB + DNSBLs) in parallel."""
    import datetime
    import time as _time

    from datetime import timezone

    start = _time.monotonic()

    # Build parallel tasks
    tasks: dict[str, asyncio.Task[Any]] = {}

    if config.abuseipdb_key:
        tasks["abuseipdb"] = asyncio.create_task(
            check_abuseipdb(ip, config.abuseipdb_key),
            name="abuseipdb",
        )

    dnsbl_zones = list(config.dnsbl_zones)
    dnsbl_tasks: dict[str, asyncio.Task[bool | None]] = {}
    for zone in dnsbl_zones:
        dnsbl_tasks[zone] = asyncio.create_task(
            check_dnsbl(ip, zone),
            name=f"dnsbl:{zone}",
        )

    # Gather results
    abuseipdb_result: dict[str, Any] = {}
    if "abuseipdb" in tasks:
        abuseipdb_result = await tasks["abuseipdb"]

    dnsbl_results: dict[str, bool | None] = {}
    if dnsbl_tasks:
        gathered = await asyncio.gather(*dnsbl_tasks.values(), return_exceptions=True)
        for zone, result in zip(dnsbl_zones, gathered):
            dnsbl_results[zone] = result if isinstance(result, bool) else None

    # Aggregate
    listed_zones = [z for z, r in dnsbl_results.items() if r is True]
    unlisted_zones = [z for z, r in dnsbl_results.items() if r is False]
    indeterminate_zones = [z for z, r in dnsbl_results.items() if r is None]

    elapsed = _time.monotonic() - start

    return {
        "ip": ip,
        "timestamp": datetime.datetime.now(timezone.utc).isoformat(),
        "abuseipdb": abuseipdb_result,
        "dnsbl": {
            "total": len(dnsbl_results),
            "listed": len(listed_zones),
            "listed_zones": listed_zones,
            "unlisted_zones": unlisted_zones,
            "indeterminate_zones": indeterminate_zones,
        },
        "elapsed_ms": round(elapsed * 1000),
    }


async def checker_loop(
    config: Any,  # Config
    log: Any,  # async callable
    stop_event: asyncio.Event,
) -> None:
    """Periodically poll IP reputation sources."""
    chk = config.checker

    while not stop_event.is_set():
        try:
            ip = await get_public_ip()
            result = await check_all(ip, chk)
            await log("reputation_check", source=ip, **result)
        except Exception as e:
            await log("reputation_error", source="checker", error=str(e))

        # Sleep in small increments to respond to stop_event promptly
        for _ in range(int(chk.poll_interval_seconds)):
            if stop_event.is_set():
                return
            await asyncio.sleep(1)
