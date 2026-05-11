"""
main.py — TI Aggregator Orchestrator

Usage:
    python main.py              # Run continuously (scheduled)
    python main.py --once       # Run all collectors once and exit
    python main.py --alerts     # Only dispatch pending alerts
    python main.py --digest     # Send daily digest now

Requirements:
    pip install requests feedparser pyyaml schedule
"""

import argparse
import logging
import os
import sys
import time
import yaml
import schedule

# Add parent dir to path so collectors can import db
sys.path.insert(0, os.path.dirname(__file__))

import db
from collectors.abuse_ch      import run_all as run_abuse_ch
from collectors.rss_monitor   import collect_rss
from collectors.paste_monitor import collect_paste_monitor
from collectors.otx           import collect_otx
from alerting.telegram_alert  import (
    alert_new_iocs, alert_relevant_feeds, alert_paste_hits,
    send_daily_digest, send_startup_message
)

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("ti_aggregator.log"),
    ]
)
log = logging.getLogger(__name__)


# ── Config loader ─────────────────────────────────────────────────────────────

def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "config.yaml")
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


# ── Task runners ──────────────────────────────────────────────────────────────

def task_abuse_ch(cfg):
    log.info("=== Running abuse.ch collectors ===")
    new_iocs = run_abuse_ch()
    if new_iocs > 0:
        dispatch_alerts(cfg)


def task_rss(cfg):
    log.info("=== Running RSS monitor ===")
    keywords        = cfg.get("keywords", [])
    sector_keywords = cfg.get("sector_keywords", [])
    feeds           = cfg.get("rss_feeds", [])
    new_items = collect_rss(feeds, keywords, sector_keywords)
    if new_items > 0:
        dispatch_alerts(cfg)


def task_paste(cfg):
    log.info("=== Running paste site monitor ===")
    keywords = cfg.get("keywords", [])
    new_hits = collect_paste_monitor(keywords)
    if new_hits > 0:
        dispatch_alerts(cfg)


def task_otx(cfg):
    log.info("=== Running OTX collector ===")
    api_key = cfg.get("api_keys", {}).get("otx", "")
    new_iocs = collect_otx(api_key)
    if new_iocs > 0:
        dispatch_alerts(cfg)


def dispatch_alerts(cfg):
    """Send pending alerts via Telegram."""
    bot_token = cfg.get("telegram", {}).get("bot_token", "")
    chat_id   = cfg.get("telegram", {}).get("chat_id", "")

    if not bot_token or bot_token == "YOUR_BOT_TOKEN_HERE":
        log.warning("Telegram not configured. Skipping alerts.")
        return

    alert_new_iocs(bot_token, chat_id)
    time.sleep(1)
    alert_relevant_feeds(bot_token, chat_id)
    time.sleep(1)
    alert_paste_hits(bot_token, chat_id)


def task_digest(cfg):
    log.info("=== Sending daily digest ===")
    bot_token = cfg.get("telegram", {}).get("bot_token", "")
    chat_id   = cfg.get("telegram", {}).get("chat_id", "")
    send_daily_digest(bot_token, chat_id)


# ── Main ──────────────────────────────────────────────────────────────────────

def run_once(cfg):
    """Run all collectors once and exit."""
    log.info("Running all collectors once...")
    task_abuse_ch(cfg)
    task_rss(cfg)
    task_paste(cfg)
    task_otx(cfg)
    dispatch_alerts(cfg)
    log.info("Done. Check ti_aggregator.db for results.")


def run_scheduled(cfg):
    """Run continuously on a schedule defined in config.yaml."""
    sched = cfg.get("schedule", {})

    schedule.every(sched.get("abuse_ch",      60)).minutes.do(task_abuse_ch, cfg)
    schedule.every(sched.get("rss_feeds",     30)).minutes.do(task_rss,      cfg)
    schedule.every(sched.get("paste_monitor", 20)).minutes.do(task_paste,    cfg)
    schedule.every(sched.get("otx",          120)).minutes.do(task_otx,      cfg)
    schedule.every(sched.get("daily_digest", 480)).minutes.do(task_digest,   cfg)

    log.info("Scheduler started. Press Ctrl+C to stop.")
    log.info("Schedule:")
    log.info("  abuse.ch     → every %d min", sched.get("abuse_ch", 60))
    log.info("  RSS feeds    → every %d min", sched.get("rss_feeds", 30))
    log.info("  Paste sites  → every %d min", sched.get("paste_monitor", 20))
    log.info("  OTX          → every %d min", sched.get("otx", 120))
    log.info("  Daily digest → every %d min", sched.get("daily_digest", 480))

    # Send startup Telegram notification
    bot_token = cfg.get("telegram", {}).get("bot_token", "")
    chat_id   = cfg.get("telegram", {}).get("chat_id", "")
    if bot_token and bot_token != "YOUR_BOT_TOKEN_HERE":
        send_startup_message(bot_token, chat_id)

    # Run all immediately on startup
    run_once(cfg)

    while True:
        schedule.run_pending()
        time.sleep(30)


def main():
    parser = argparse.ArgumentParser(description="Threat Intelligence Aggregator")
    parser.add_argument("--once",    action="store_true", help="Run all collectors once and exit")
    parser.add_argument("--alerts",  action="store_true", help="Dispatch pending alerts only")
    parser.add_argument("--digest",  action="store_true", help="Send daily digest now")
    args = parser.parse_args()

    # Initialise database
    db.init_db()

    cfg = load_config()

    if args.alerts:
        dispatch_alerts(cfg)
    elif args.digest:
        task_digest(cfg)
    elif args.once:
        run_once(cfg)
    else:
        run_scheduled(cfg)


if __name__ == "__main__":
    main()
