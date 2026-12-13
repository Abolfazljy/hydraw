#!/usr/bin/env python3
"""Hourly cron: usage snapshot + enforcement (panel also enforces
every minute in a background thread; this is the safety net)."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import panel


def main():
    data = panel.load_data()
    counters = panel.read_counters()
    total = sum(panel.customer_usage(c, counters)
                for c in data["customers"])
    history = panel.load_json(panel.HISTORY_FILE, [])
    history.append({"t": int(time.time()), "total": total})
    panel.save_json(panel.HISTORY_FILE, history[-24 * 30:])
    panel.enforce_limits()


if __name__ == "__main__":
    main()
