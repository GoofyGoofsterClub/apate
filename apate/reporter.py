"""Timeline report generation from Apate event logs."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text


@dataclass
class ReportEvent:
    """A single logged event from the Apate run."""

    timestamp: str  # ISO 8601
    event_type: str
    source: str
    details: dict[str, Any] = field(default_factory=dict)


class Reporter:
    """Reads the Apate event log and produces terminal + JSON reports."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.events: list[ReportEvent] = []
        self._load()

    def _load(self) -> None:
        """Load events from the JSON-lines log file."""
        if not self.log_path.exists():
            return

        with open(self.log_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    self.events.append(
                        ReportEvent(
                            timestamp=raw.get("timestamp", ""),
                            event_type=raw.get("event_type", "unknown"),
                            source=raw.get("source", ""),
                            details=raw.get("details", {}),
                        )
                    )
                except json.JSONDecodeError:
                    continue

    # ------------------------------------------------------------------
    # Analysis helpers
    # ------------------------------------------------------------------

    def _events_by_type(self, event_type: str) -> list[ReportEvent]:
        return [e for e in self.events if e.event_type == event_type]

    def _timeline(self) -> list[ReportEvent]:
        """Return events sorted by timestamp."""
        return sorted(self.events, key=lambda e: e.timestamp)

    def _first_captcha_per_target(self) -> dict[str, ReportEvent]:
        """Find the first captcha/block event per probe target."""
        captcha_events = [
            e
            for e in self.events
            if e.event_type == "captcha_detected"
        ]
        first: dict[str, ReportEvent] = {}
        for e in sorted(captcha_events, key=lambda e: e.timestamp):
            if e.source not in first:
                first[e.source] = e
        return first

    def _dnsbl_timeline(self) -> dict[str, list[tuple[str, str]]]:
        """Build a timeline of DNSBL listing/delisting events per zone."""
        zone_events: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for e in self.events:
            if e.event_type == "reputation_check":
                dnsbl_data = e.details.get("dnsbl", {})
                listed = dnsbl_data.get("listed_zones", [])
                unlisted = dnsbl_data.get("unlisted_zones", [])
                for z in listed:
                    zone_events[z].append((e.timestamp, "listed"))
                for z in unlisted:
                    zone_events[z].append((e.timestamp, "unlisted"))
        return zone_events

    def _abuse_score_timeline(self) -> list[tuple[str, int]]:
        """Extract AbuseIPDB confidence score changes over time."""
        scores: list[tuple[str, int]] = []
        for e in self.events:
            if e.event_type == "reputation_check":
                abuse = e.details.get("abuseipdb", {})
                if isinstance(abuse, dict) and "abuseConfidenceScore" in abuse:
                    scores.append((e.timestamp, abuse["abuseConfidenceScore"]))
        return scores

    # ------------------------------------------------------------------
    # Terminal summary
    # ------------------------------------------------------------------

    def print_summary(self, console: Console | None = None) -> None:
        """Print a rich-formatted summary of the run."""
        if console is None:
            console = Console()

        if not self.events:
            console.print("[yellow]No events logged — nothing to report.[/]")
            return

        console.print()
        console.print(Text(" Apate Run Report ", style="bold white on blue"))
        console.print()

        # --- Run overview ---
        total_events = len(self.events)
        event_types = defaultdict(int)
        for e in self.events:
            event_types[e.event_type] += 1

        first_ts = self.events[0].timestamp[:19] if self.events else "N/A"
        last_ts = self.events[-1].timestamp[:19] if self.events else "N/A"

        console.print(f"  Events: {total_events}  |  From: {first_ts}  |  To: {last_ts}")
        console.print()

        overview = Table(title="Event Counts")
        overview.add_column("Event Type", style="cyan")
        overview.add_column("Count", justify="right", style="green")
        for etype, count in sorted(event_types.items(), key=lambda x: -x[1]):
            overview.add_row(etype, str(count))
        console.print(overview)
        console.print()

        # --- Captcha / block timeline ---
        first_captchas = self._first_captcha_per_target()
        if first_captchas:
            cap_table = Table(title="First Captcha/Block Per Target")
            cap_table.add_column("Target", style="cyan")
            cap_table.add_column("Type", style="red")
            cap_table.add_column("Timestamp", style="dim")
            for target, event in first_captchas.items():
                cap_table.add_row(
                    target,
                    event.details.get("captcha_type", "unknown"),
                    event.timestamp[:19],
                )
            console.print(cap_table)
            console.print()

        # --- AbuseIPDB score timeline ---
        scores = self._abuse_score_timeline()
        if scores:
            score_table = Table(title="AbuseIPDB Confidence Score Timeline")
            score_table.add_column("Timestamp", style="dim")
            score_table.add_column("Score", justify="right", style="yellow")
            # Show first, last, and peak
            key_points = [scores[0]]
            if len(scores) > 1:
                key_points.append(scores[-1])
            peak = max(scores, key=lambda x: x[1])
            if peak not in key_points:
                key_points.append(peak)
            key_points.sort(key=lambda x: x[0])

            for ts, score in key_points:
                style = "bold red" if score >= 80 else "yellow"
                score_table.add_row(ts[:19], f"[{style}]{score}[/]")
            console.print(score_table)
            console.print()

            peak_score = max(s[1] for s in scores)
            console.print(f"  Peak abuse confidence score: [bold red]{peak_score}%[/]")
            console.print()

        # --- DNSBL status ---
        dnsbl_timeline = self._dnsbl_timeline()
        if dnsbl_timeline:
            dnsbl_table = Table(title="DNSBL Listings")
            dnsbl_table.add_column("Zone", style="cyan")
            dnsbl_table.add_column("Status", style="yellow")
            for zone, events in dnsbl_timeline.items():
                last = events[-1][1] if events else "unknown"
                color = "red" if last == "listed" else "green"
                dnsbl_table.add_row(zone, f"[{color}]{last}[/]")
            console.print(dnsbl_table)
            console.print()

    # ------------------------------------------------------------------
    # JSON report
    # ------------------------------------------------------------------

    def save_report(self, path: str | Path) -> None:
        """Save a structured JSON report to disk."""
        path = Path(path)

        first_captchas = self._first_captcha_per_target()
        scores = self._abuse_score_timeline()
        dnsbl = self._dnsbl_timeline()

        report: dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(self.events),
            "first_event": self.events[0].timestamp if self.events else None,
            "last_event": self.events[-1].timestamp if self.events else None,
            "captcha_timeline": [
                {
                    "target": target,
                    "type": event.details.get("captcha_type"),
                    "timestamp": event.timestamp,
                }
                for target, event in first_captchas.items()
            ],
            "abuseipdb_peak_score": max(s[1] for s in scores) if scores else None,
            "abuseipdb_score_timeline": [
                {"timestamp": ts, "score": score} for ts, score in scores
            ],
            "dnsbl_status": {
                zone: events[-1][1] if events else "unknown"
                for zone, events in dnsbl.items()
            },
            "events": [
                {
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                    "source": e.source,
                    "details": e.details,
                }
                for e in self.events
            ],
        }

        with open(path, "w") as f:
            json.dump(report, f, indent=2, default=str)

    def to_json(self) -> str:
        """Return the full report as a JSON string."""
        first_captchas = self._first_captcha_per_target()
        scores = self._abuse_score_timeline()

        report: dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(self.events),
            "captcha_timeline": [
                {
                    "target": target,
                    "type": event.details.get("captcha_type"),
                    "timestamp": event.timestamp,
                }
                for target, event in first_captchas.items()
            ],
            "abuseipdb_peak_score": max(s[1] for s in scores) if scores else None,
            "events": [
                {
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                    "source": e.source,
                    "details": e.details,
                }
                for e in self.events
            ],
        }
        return json.dumps(report, indent=2, default=str)
