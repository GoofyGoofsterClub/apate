from __future__ import annotations

import asyncio
import json
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .aggressor import aggressor_loop
from .checker import checker_loop, get_public_ip, check_all
from .config import Config
from .monitor import monitor_loop
from .port_knocker import port_knocker_loop
from .reporter import Reporter
from .waf_trigger import waf_trigger_loop

console = Console()


def _make_event_logger(log_path: Path, json_lines: bool = False):
    """Create an async event logger that writes JSON lines to a file."""

    log_lock = asyncio.Lock()

    async def log_event(event_type: str, source: str = "", **details: Any) -> None:
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "source": source,
            "details": details,
        }
        async with log_lock:
            with open(log_path, "a") as f:
                f.write(json.dumps(event, default=str) + "\n")
        if json_lines:
            console.print_json(json.dumps(event))

    return log_event


async def _run_pipeline(
    config: Config,
    total_duration: int | None,
    inflate_only: bool = False,
) -> None:
    """Execute the full Apate pipeline with concurrent loops."""
    log_path = Path(config.output.log_file)
    log = _make_event_logger(log_path, config.output.json_lines)

    stop_inflate = asyncio.Event()
    stop_all = asyncio.Event()

    loop = asyncio.get_running_loop()
    shutdown_event = asyncio.Event()

    def _sigint_handler() -> None:
        console.print("\n[yellow]SIGINT received — shutting down...[/]")
        shutdown_event.set()

    try:
        loop.add_signal_handler(signal.SIGINT, _sigint_handler)
    except NotImplementedError:
        pass


    all_tasks: list[asyncio.Task[None]] = []

    if config.aggressor.enabled:
        all_tasks.append(
            asyncio.create_task(aggressor_loop(config, log, stop_inflate), name="aggressor")
        )
    if config.waf_trigger.enabled:
        all_tasks.append(
            asyncio.create_task(waf_trigger_loop(config, log, stop_inflate), name="waf_trigger")
        )
    if config.port_knocker.enabled:
        all_tasks.append(
            asyncio.create_task(port_knocker_loop(config, log, stop_inflate), name="port_knocker")
        )
    if config.checker.enabled:
        all_tasks.append(
            asyncio.create_task(checker_loop(config, log, stop_all), name="checker")
        )
    if config.monitor.enabled:
        all_tasks.append(
            asyncio.create_task(monitor_loop(config, log, stop_all), name="monitor")
        )


    async def _inflate_timer() -> None:
        await asyncio.sleep(config.general.inflate_duration_seconds)
        if not stop_inflate.is_set():
            stop_inflate.set()
            await log("phase_transition", source="system", phase="monitor_only")
            console.print("[bold yellow]Inflate phase complete. Switching to monitor-only.[/]")

    async def _duration_timer() -> None:
        if total_duration:
            await asyncio.sleep(total_duration)
            if not shutdown_event.is_set():
                console.print("[bold yellow]Total duration reached. Shutting down.[/]")
                shutdown_event.set()

    async def _shutdown_watcher() -> None:
        await shutdown_event.wait()
        stop_all.set()
        if not inflate_only:
            stop_inflate.set()

    if not inflate_only:
        all_tasks.append(asyncio.create_task(_inflate_timer(), name="inflate_timer"))

    all_tasks.append(asyncio.create_task(_duration_timer(), name="duration_timer"))
    all_tasks.append(asyncio.create_task(_shutdown_watcher(), name="shutdown_watcher"))


    try:
        # Wait until shutdown is triggered (by timer or SIGINT)
        while not shutdown_event.is_set():
            # Check if any task died unexpectedly
            done, _pending = await asyncio.wait(
                all_tasks,
                timeout=1.0,
                return_when=asyncio.FIRST_EXCEPTION,
            )
            for t in done:
                exc = t.exception()
                if exc and not isinstance(exc, asyncio.CancelledError):
                    console.print(f"[red]Task {t.get_name()} failed: {exc}[/]")
                    shutdown_event.set()
                    break
    finally:
        # Signal everything to stop
        stop_all.set()
        stop_inflate.set()
        # Cancel all running tasks
        for t in all_tasks:
            if not t.done():
                t.cancel()
        # Wait for cancellations with a timeout
        try:
            await asyncio.wait_for(
                asyncio.gather(*all_tasks, return_exceptions=True),
                timeout=10.0,
            )
        except asyncio.TimeoutError:
            console.print("[red]Some tasks did not shut down cleanly after 10s.[/]")

    console.print()
    reporter = Reporter(log_path)
    reporter.print_summary(console)
    if config.output.report_file:
        reporter.save_report(config.output.report_file)
        console.print(f"[dim]Report saved to {config.output.report_file}[/]")

async def _print_startup_banner(config: Config) -> None:
    """Print startup information: public IP, current reputation."""
    try:
        ip = await get_public_ip()
    except Exception:
        ip = "unknown"

    table = Table(title="Apate — Startup Status")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Public IP", ip)
    table.add_row("Config", f"inflate={config.general.inflate_duration_seconds}s, "
                    f"concurrency={config.general.max_concurrency}")

    if config.checker.enabled and config.checker.abuseipdb_key:
        try:
            result = await check_all(ip, config.checker)
            abuse = result.get("abuseipdb", {})
            if "error" not in abuse:
                table.add_row("AbuseIPDB Score", str(abuse.get("abuseConfidenceScore", "N/A")))
                table.add_row("AbuseIPDB Reports", str(abuse.get("totalReports", "N/A")))
            dnsbl = result.get("dnsbl", {})
            table.add_row("DNSBL Listed", f"{dnsbl.get('listed', 0)}/{dnsbl.get('total', 0)}")
        except Exception:
            pass

    console.print(table)
    console.print()

@click.group()
@click.option("--config", "-c", "config_path", default="config.toml",
            type=click.Path(), help="Path to config.toml")
@click.pass_context
def cli(ctx: click.Context, config_path: str) -> None:
    """Apate — VPS Abuse Rating Inflator & Block-Detection Monitor."""
    ctx.ensure_object(dict)
    try:
        ctx.obj["config"] = Config.from_toml(config_path)
    except FileNotFoundError:
        console.print("[yellow]No config.toml found — using defaults with safe test ranges.[/]")
        ctx.obj["config"] = Config()
    ctx.obj["config_path"] = config_path


@cli.command()
@click.pass_context
def check(ctx: click.Context) -> None:
    """One-shot: print current IP and reputation across all sources."""
    config: Config = ctx.obj["config"]

    async def _run() -> None:
        try:
            ip = await get_public_ip()
            console.print(f"Public IP: [bold green]{ip}[/]")
        except Exception as e:
            console.print(f"[red]Could not determine public IP: {e}[/]")
            return

        if not config.checker.enabled:
            console.print("[yellow]Checker module is disabled in config.[/]")
            return

        result = await check_all(ip, config.checker)
        console.print_json(json.dumps(result, default=str))

    asyncio.run(_run())


@cli.command()
@click.option("--duration", "-d", type=int, default=None,
            help="Total run duration in seconds (default: config inflate_duration)")
@click.pass_context
def inflate(ctx: click.Context, duration: int | None) -> None:
    """Run only the inflate phase: aggressor + WAF trigger + port knocker."""
    config: Config = ctx.obj["config"]

    async def _run() -> None:
        await _print_startup_banner(config)
        await _run_pipeline(config, total_duration=duration, inflate_only=True)

    asyncio.run(_run())


@cli.command()
@click.pass_context
def monitor(ctx: click.Context) -> None:
    """Run only the captcha/block monitor loop."""
    config: Config = ctx.obj["config"]

    async def _run() -> None:
        log_path = Path(config.output.log_file)
        log = _make_event_logger(log_path, config.output.json_lines)
        stop_event = asyncio.Event()

        console.print("[bold]Starting monitor-only mode[/]")
        await _print_startup_banner(config)

        loop = asyncio.get_running_loop()
        try:
            loop.add_signal_handler(signal.SIGINT, stop_event.set)
        except NotImplementedError:
            pass

        await monitor_loop(config, log, stop_event)

    asyncio.run(_run())


@cli.command()
@click.option("--duration", "-d", type=int, default=None,
            help="Total run duration in seconds")
@click.pass_context
def run(ctx: click.Context, duration: int | None) -> None:
    """Run everything: inflate + monitor concurrently, then report."""
    config: Config = ctx.obj["config"]

    async def _main() -> None:
        await _print_startup_banner(config)
        await _run_pipeline(config, total_duration=duration, inflate_only=False)

    asyncio.run(_main())


@cli.command()
@click.option("--log-file", "-l", default="apate.log",
            type=click.Path(exists=True), help="Path to the event log file")
@click.pass_context
def report(ctx: click.Context, log_file: str) -> None:
    """Print a timeline report from a previous run's log file."""
    reporter = Reporter(log_file)

    if not reporter.events:
        console.print(f"[yellow]No events found in {log_file}[/]")
        return

    reporter.print_summary(console)
