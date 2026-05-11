"""
collectors/abuse_ch.py — Pull IOCs from abuse.ch services.

Sources (ALL FREE, no API key required):
  - URLhaus      → malicious URLs & domains
  - Feodo Tracker → botnet C2 IPs (Emotet, Dridex, TrickBot etc.)
  - MalwareBazaar → recent malware hashes
"""

import requests
import json
import csv
import io
import logging
from db import upsert_ioc

log = logging.getLogger(__name__)

HEADERS = {"User-Agent": "TI-Aggregator/1.0 (research)"}
TIMEOUT = 15


# ── URLhaus ───────────────────────────────────────────────────────────────────

def collect_urlhaus(limit=100):
    """
    Fetch recent malicious URLs from URLhaus.
    Returns count of new IOCs added.
    """
    url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    log.info("[URLhaus] Fetching recent malicious URLs...")
    new_count = 0

    try:
        resp = requests.post(url, data={"limit": limit}, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()

        if data.get("query_status") != "is_available":
            log.warning("[URLhaus] Unexpected status: %s", data.get("query_status"))
            return 0

        for entry in data.get("urls", []):
            ioc_url   = entry.get("url", "")
            ioc_host  = entry.get("host", "")
            tags      = ",".join(entry.get("tags") or [])
            threat    = entry.get("url_status", "malicious")

            if ioc_url:
                is_new = upsert_ioc("url", ioc_url, "urlhaus", tags=tags, threat_type=threat)
                if is_new:
                    new_count += 1

            if ioc_host:
                # Could be IP or domain
                ioc_type = "ip" if _is_ip(ioc_host) else "domain"
                upsert_ioc(ioc_type, ioc_host, "urlhaus", tags=tags, threat_type="malware-host")

        log.info("[URLhaus] Done. %d new IOCs added.", new_count)
        return new_count

    except Exception as e:
        log.error("[URLhaus] Error: %s", e)
        return 0


# ── Feodo Tracker ─────────────────────────────────────────────────────────────

def collect_feodo():
    """
    Fetch botnet C2 IP blocklist from Feodo Tracker.
    Covers: Emotet, Dridex, TrickBot, QakBot, BazarLoader.
    """
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    log.info("[Feodo] Fetching botnet C2 IPs...")
    new_count = 0

    try:
        resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()

        for entry in data:
            ip        = entry.get("ip_address", "")
            malware   = entry.get("malware", "")
            port      = entry.get("port", "")
            tags      = f"{malware},port:{port}" if port else malware

            if ip:
                is_new = upsert_ioc("ip", ip, "feodo", tags=tags, threat_type=f"c2:{malware}")
                if is_new:
                    new_count += 1

        log.info("[Feodo] Done. %d new C2 IPs added.", new_count)
        return new_count

    except Exception as e:
        log.error("[Feodo] Error: %s", e)
        return 0


# ── MalwareBazaar ─────────────────────────────────────────────────────────────

def collect_malwarebazaar(limit=100):
    """
    Fetch recent malware samples (file hashes) from MalwareBazaar.
    """
    url = "https://mb-api.abuse.ch/api/v1/"
    log.info("[MalwareBazaar] Fetching recent malware hashes...")
    new_count = 0

    try:
        resp = requests.post(
            url,
            data={"query": "get_recent", "selector": "time"},
            headers=HEADERS,
            timeout=TIMEOUT
        )
        resp.raise_for_status()
        data = resp.json()

        if data.get("query_status") != "ok":
            log.warning("[MalwareBazaar] Status: %s", data.get("query_status"))
            return 0

        for sample in data.get("data", [])[:limit]:
            sha256    = sample.get("sha256_hash", "")
            tags      = ",".join(sample.get("tags") or [])
            malware   = sample.get("signature") or sample.get("file_type", "")
            file_name = sample.get("file_name", "")
            full_tags = f"{tags},{file_name}".strip(",")

            if sha256:
                is_new = upsert_ioc("hash", sha256, "malwarebazaar",
                                    tags=full_tags, threat_type=malware)
                if is_new:
                    new_count += 1

        log.info("[MalwareBazaar] Done. %d new hashes added.", new_count)
        return new_count

    except Exception as e:
        log.error("[MalwareBazaar] Error: %s", e)
        return 0


# ── Utility ───────────────────────────────────────────────────────────────────

def _is_ip(value):
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def run_all():
    total = 0
    total += collect_urlhaus()
    total += collect_feodo()
    total += collect_malwarebazaar()
    return total
