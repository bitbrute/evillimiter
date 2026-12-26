"""Curses-based bandwidth monitor UI.

Renders live snapshots from the BandwidthMonitor for all currently
tracked hosts.  Called by MainMenu._monitor_handler.
"""
from __future__ import annotations

import time
from typing import Any


def run_monitor_ui(runtime: Any, interval: float = 0.5) -> None:
    """Run a curses TUI showing per-host bandwidth until 'q' is pressed.

    Uses monitor.snapshot() only — never resets or mutates counters.
    """
    import curses

    def display(stdscr):
        curses.curs_set(0)
        stdscr.nodelay(1)
        stdscr.timeout(100)
        if curses.has_colors():
            curses.init_pair(1, curses.COLOR_YELLOW, curses.COLOR_BLACK)
            curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)
            curses.init_pair(3, curses.COLOR_CYAN, curses.COLOR_BLACK)

        scroll_pos = 0

        while True:
            hosts = _monitored_hosts(runtime)
            rows = []
            for idx, h in enumerate(hosts):
                snap = runtime.monitor.snapshot(h)
                if snap is None:
                    continue
                rows.append((idx, h, snap))

            max_y, max_x = stdscr.getmaxyx()
            pad_h = len(rows) + 8
            pad_w = max(80, max_x)
            pad = curses.newpad(pad_h, pad_w)

            try:
                title = "=== Bandwidth Monitor (↑/↓ or j/k scroll, q quit) ==="
                attr = curses.color_pair(2) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
                pad.addstr(0, 2, title, attr)
            except curses.error:
                pass

            # Header
            y = 2
            headers = [
                ("ID", 5), ("IP", 18), ("Hostname", 20),
                ("Current (up/dn)", 22), ("Total (up/dn)", 18), ("Packets (up/dn)", 16),
            ]
            for label, width in headers:
                try:
                    attr = curses.color_pair(1) | curses.A_BOLD if curses.has_colors() else curses.A_BOLD
                    pad.addstr(y, 2 + sum(w for _, w in headers[:headers.index((label, width))]), label, attr)
                except curses.error:
                    pass
            y += 1

            # Data rows
            for idx, h, snap in rows:
                x = 2
                vals = [
                    str(idx),
                    h.ip or "-",
                    (h.name or "")[:18],
                    "↑ {} / ↓ {}".format(snap.upload_rate, snap.download_rate),
                    "↑ {} / ↓ {}".format(snap.upload_total, snap.download_total),
                    "↑ {} / ↓ {}".format(snap.upload_packets, snap.download_packets),
                ]
                for j, (label, w) in enumerate(headers):
                    try:
                        pad.addstr(y, x, vals[j][:w], curses.color_pair(3) if j == 0 and curses.has_colors() else curses.A_NORMAL)
                    except curses.error:
                        pass
                    x += w
                y += 1

            # Footer
            y += 1
            footer = "Interval: {}ms | {} host(s)".format(int(interval * 1000), len(rows))
            try:
                pad.addstr(y, 2, footer)
            except curses.error:
                pass

            content_height = y + 2
            max_scroll = max(0, content_height - max_y + 1)
            scroll_pos = max(0, min(scroll_pos, max_scroll))
            try:
                pad.refresh(scroll_pos, 0, 0, 0, max_y - 1, max_x - 1)
            except curses.error:
                pass

            try:
                key = stdscr.getch()
                if key != -1:
                    if key in (ord("q"), ord("Q"), 27):
                        return
                    elif key in (curses.KEY_UP, ord("k"), ord("K")):
                        scroll_pos = max(0, scroll_pos - 1)
                    elif key in (curses.KEY_DOWN, ord("j"), ord("J")):
                        scroll_pos = min(max_scroll, scroll_pos + 1)
            except curses.error:
                pass

            time.sleep(interval)

    try:
        curses.wrapper(display)
    except KeyboardInterrupt:
        pass
    except curses.error:
        pass


def _monitored_hosts(runtime: Any):
    """Return hosts currently in the monitor's index."""
    try:
        monitor = runtime.monitor
        # Use registry snapshot; monitor only reports for added hosts
        return list(runtime.registry.snapshot())
    except Exception:
        return []
