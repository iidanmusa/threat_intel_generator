"""
alerting/telegram_alert.py — Send alerts via Telegram Bot API.

Setup (takes 2 minutes):
  1. Open Telegram, search for @BotFather
  2. Send /newbot, follow the prompts → you get a bot token
  3. Start a chat with your new bot (or add to a group)
  4. Get your chat ID by visiting:
     https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates
     after sending your bot a message — look for "chat":{"id": ...}
  5. Paste token and chat_id into config.yaml
"""

import requests
import logging
import time
from db import (
    get_unalerted_iocs, mark_ioc_alerted,
    get_unalerted_feed_items, mark_feed_alerted,
    get_unalerted_paste_hits, mark_paste_alerted,
    get_stats, log_alert
)

log = logging.getLogger(__name__)

TG_API = "https://api.telegram.org/bot{token}/sendMessage"


def send_message(bot_token, chat_id, text, parse_mode="HTML"):
    """Send a message via Telegram Bot API."""
    if not bot_token or bot_token == "YOUR_BOT_TOKEN_HERE":
        log.warning("[Telegram] Bot token not configured.")
        return False

    url = TG_API.format(token=bot_token)
    payload = {
        "chat_id":    chat_id,
        "text":       text[:4096],  # Telegram message limit
        "parse_mode": parse_mode,
        "disable_web_page_preview": True,
    }
    try:
        resp = requests.post(url, json=payload, timeout=10)
        resp.raise_for_status()
        return True
    except Exception as e:
        log.error("[Telegram] Failed to send message: %s", e)
        return False


# ── IOC Alerts ────────────────────────────────────────────────────────────────

def alert_new_iocs(bot_token, chat_id):
    """Send alert for each batch of new unalerted IOCs."""
    iocs = get_unalerted_iocs(limit=20)
    if not iocs:
        return 0

    sent = 0
    # Group IOCs into a single message (max 10 per message)
    batch = list(iocs)[:10]
    lines = ["🚨 <b>New IOCs Detected</b>", ""]

    type_emojis = {"ip": "🖥", "domain": "🌐", "url": "🔗", "hash": "#️⃣"}

    for ioc in batch:
        emoji = type_emojis.get(ioc["ioc_type"], "•")
        lines.append(f"{emoji} <b>{ioc['ioc_type'].upper()}</b> | Source: {ioc['source']}")
        lines.append(f"   <code>{ioc['value'][:80]}</code>")
        if ioc["threat_type"]:
            lines.append(f"   ⚠️ {ioc['threat_type']}")
        if ioc["tags"]:
            lines.append(f"   🏷 {ioc['tags'][:60]}")
        lines.append("")

    lines.append(f"<i>+{len(iocs) - len(batch)} more in database</i>" if len(iocs) > 10 else "")

    text = "\n".join(lines).strip()
    ok = send_message(bot_token, chat_id, text)

    if ok:
        for ioc in batch:
            mark_ioc_alerted(ioc["id"])
            log_alert("ioc", ioc["value"])
        sent = len(batch)
        log.info("[Telegram] Sent IOC alert (%d IOCs).", sent)

    return sent


# ── Feed Alerts ───────────────────────────────────────────────────────────────

def alert_relevant_feeds(bot_token, chat_id):
    """Send alert for relevant new feed articles."""
    items = get_unalerted_feed_items(relevant_only=True, limit=5)
    if not items:
        return 0

    sent = 0
    for item in items:
        text = (
            f"📰 <b>Threat Intel Article</b>\n\n"
            f"<b>{item['title']}</b>\n"
            f"Source: {item['source']}\n\n"
            f"{item['summary'][:200]}...\n\n"
            f"🔗 <a href='{item['url']}'>Read more</a>"
        )
        ok = send_message(bot_token, chat_id, text)
        if ok:
            mark_feed_alerted(item["id"])
            log_alert("feed", item["title"])
            sent += 1
            time.sleep(1)  # Avoid Telegram rate limits

    log.info("[Telegram] Sent %d feed alerts.", sent)
    return sent


# ── Paste Alerts ──────────────────────────────────────────────────────────────

def alert_paste_hits(bot_token, chat_id):
    """Send alert for paste site keyword hits."""
    hits = get_unalerted_paste_hits(limit=5)
    if not hits:
        return 0

    sent = 0
    for hit in hits:
        text = (
            f"📋 <b>Paste Site Hit</b>\n\n"
            f"🔑 Keyword: <code>{hit['keyword']}</code>\n"
            f"Platform: {hit['platform']}\n"
            f"🔗 <a href='{hit['paste_url']}'>View paste</a>\n\n"
            f"<b>Snippet:</b>\n<code>{hit['snippet'][:300]}</code>"
        )
        ok = send_message(bot_token, chat_id, text)
        if ok:
            mark_paste_alerted(hit["id"])
            log_alert("paste", hit["keyword"])
            sent += 1
            time.sleep(1)

    log.info("[Telegram] Sent %d paste alerts.", sent)
    return sent


# ── Daily Digest ──────────────────────────────────────────────────────────────

def send_daily_digest(bot_token, chat_id):
    """Send a summary digest of database stats and activity."""
    stats = get_stats()

    text = (
        f"📊 <b>TI Aggregator — Daily Digest</b>\n\n"
        f"🗄 <b>Database Stats</b>\n"
        f"  IOCs collected:    {stats.get('iocs', 0)}\n"
        f"  Feed articles:     {stats.get('feed_items', 0)}\n"
        f"  Paste hits:        {stats.get('paste_hits', 0)}\n"
        f"  Alerts sent:       {stats.get('alert_log', 0)}\n\n"
        f"<i>Tip: Query ti_aggregator.db with SQLite Browser "
        f"for full details and pivoting.</i>"
    )
    ok = send_message(bot_token, chat_id, text)
    if ok:
        log_alert("digest", "daily digest sent")
        log.info("[Telegram] Daily digest sent.")
    return ok


def send_startup_message(bot_token, chat_id):
    """Notify on startup."""
    text = (
        "✅ <b>TI Aggregator Online</b>\n\n"
        "Monitoring:\n"
        "  • URLhaus, Feodo, MalwareBazaar (abuse.ch)\n"
        "  • Threat intel RSS feeds\n"
        "  • Paste site keyword monitoring\n"
        "  • AlienVault OTX (if key configured)\n\n"
        "You'll receive alerts here as new intelligence is collected."
    )
    send_message(bot_token, chat_id, text)
