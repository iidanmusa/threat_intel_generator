"""
collectors/rss_monitor.py — Monitor threat intelligence RSS feeds.

No API key needed. Checks each feed for new articles and scores
them for relevance against your configured keywords.
"""

import feedparser
import logging
from datetime import datetime
from db import insert_feed_item

log = logging.getLogger(__name__)


def score_relevance(text, keywords, sector_keywords):
    """
    Simple relevance scorer.
    Returns (score, matched_keywords).
    Score > 0 means relevant.
    """
    text_lower = text.lower()
    matched = []

    for kw in keywords:
        if kw.lower() in text_lower:
            matched.append(kw)

    sector_hits = sum(1 for kw in sector_keywords if kw.lower() in text_lower)

    score = len(matched) * 10 + sector_hits * 2
    return score, matched


def collect_rss(feeds_config, keywords, sector_keywords):
    """
    Parse all configured RSS feeds.
    Returns count of new relevant items.
    """
    new_relevant = 0
    new_total = 0

    for feed_conf in feeds_config:
        name = feed_conf["name"]
        url  = feed_conf["url"]
        log.info("[RSS] Parsing: %s", name)

        try:
            feed = feedparser.parse(url)

            if feed.bozo and not feed.entries:
                log.warning("[RSS] Could not parse %s: %s", name, feed.bozo_exception)
                continue

            for entry in feed.entries[:20]:  # cap at 20 most recent per feed
                title     = entry.get("title", "No title")
                link      = entry.get("link", "")
                summary   = entry.get("summary", entry.get("description", ""))
                published = entry.get("published", entry.get("updated", ""))

                # Strip HTML tags from summary for cleaner text
                clean_summary = _strip_html(summary)[:500]

                # Score relevance
                full_text = f"{title} {clean_summary}"
                score, matched = score_relevance(full_text, keywords, sector_keywords)
                is_relevant = 1 if score > 0 else 0

                is_new = insert_feed_item(
                    source    = name,
                    title     = title,
                    url       = link,
                    published = published,
                    summary   = clean_summary,
                    relevant  = is_relevant,
                )

                if is_new:
                    new_total += 1
                    if is_relevant:
                        new_relevant += 1
                        log.info("[RSS] RELEVANT: [%s] %s (matched: %s)", name, title, matched)

        except Exception as e:
            log.error("[RSS] Error parsing %s: %s", name, e)

    log.info("[RSS] Done. %d new items, %d relevant.", new_total, new_relevant)
    return new_relevant


def _strip_html(text):
    """Basic HTML tag removal without external dependencies."""
    import re
    clean = re.sub(r"<[^>]+>", " ", text)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean
