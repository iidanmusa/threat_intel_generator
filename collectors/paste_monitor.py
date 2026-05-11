"""
collectors/paste_monitor.py — Monitor paste sites for keyword mentions.

Uses psbdmp.ws (a public paste search index) — no API key needed.
Useful for detecting brand mentions, leaked credentials, or
infrastructure data appearing in public pastes.
"""

import requests
import logging
from db import insert_paste_hit

log = logging.getLogger(__name__)

HEADERS = {"User-Agent": "TI-Aggregator/1.0 (research)"}
TIMEOUT = 15

PSBDMP_SEARCH = "https://psbdmp.ws/api/v3/search/{keyword}"
PSBDMP_PASTE  = "https://psbdmp.ws/api/v3/get/{paste_id}"


def search_psbdmp(keyword):
    """
    Search psbdmp.ws for a keyword.
    Returns list of paste dicts: {id, text (snippet)}.
    """
    url = PSBDMP_SEARCH.format(keyword=keyword)
    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        # psbdmp returns {"count": N, "data": [{id, text}, ...]}
        return data.get("data", [])
    except Exception as e:
        log.error("[Paste] psbdmp search error for '%s': %s", keyword, e)
        return []


def collect_paste_monitor(keywords):
    """
    Search for each keyword across paste sites.
    Returns count of new hits.
    """
    new_hits = 0
    log.info("[Paste] Monitoring %d keywords across paste sites...", len(keywords))

    for keyword in keywords:
        results = search_psbdmp(keyword)
        log.info("[Paste] Keyword '%s': %d results", keyword, len(results))

        for paste in results:
            paste_id = str(paste.get("id", ""))
            snippet  = str(paste.get("text", ""))[:300]
            paste_url = f"https://psbdmp.ws/{paste_id}"

            is_new = insert_paste_hit(
                platform  = "psbdmp",
                paste_id  = paste_id,
                paste_url = paste_url,
                keyword   = keyword,
                snippet   = snippet,
            )

            if is_new:
                new_hits += 1
                log.info("[Paste] NEW HIT — keyword: '%s' | paste: %s", keyword, paste_url)

    log.info("[Paste] Done. %d new paste hits.", new_hits)
    return new_hits
