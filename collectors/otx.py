"""
collectors/otx.py — Pull threat pulses from AlienVault OTX.

Free account required: https://otx.alienvault.com
Once registered, get your API key from:
  https://otx.alienvault.com/api → "Copy API Key"

Fetches your subscribed pulses and extracts all IOCs.
"""

import requests
import logging
from datetime import datetime, timedelta
from db import upsert_ioc

log = logging.getLogger(__name__)

OTX_BASE    = "https://otx.alienvault.com/api/v1"
TIMEOUT     = 20

# Map OTX indicator types to our internal types
TYPE_MAP = {
    "IPv4":       "ip",
    "IPv6":       "ip",
    "domain":     "domain",
    "hostname":   "domain",
    "URL":        "url",
    "FileHash-MD5":    "hash",
    "FileHash-SHA1":   "hash",
    "FileHash-SHA256": "hash",
}


def collect_otx(api_key, hours_back=24):
    """
    Fetch pulses modified in the last `hours_back` hours.
    Returns count of new IOCs added.
    """
    if not api_key:
        log.info("[OTX] No API key configured, skipping.")
        return 0

    headers = {
        "X-OTX-API-KEY": api_key,
        "User-Agent": "TI-Aggregator/1.0",
    }

    since = (datetime.utcnow() - timedelta(hours=hours_back)).strftime("%Y-%m-%dT%H:%M:%S")
    url   = f"{OTX_BASE}/pulses/subscribed"
    params = {"modified_since": since, "limit": 50}

    log.info("[OTX] Fetching pulses since %s...", since)
    new_count = 0

    try:
        while url:
            resp = requests.get(url, headers=headers, params=params, timeout=TIMEOUT)
            resp.raise_for_status()
            data = resp.json()

            for pulse in data.get("results", []):
                pulse_name = pulse.get("name", "")
                tags       = ",".join(pulse.get("tags", []))
                malware    = pulse.get("malware_families", [{}])
                threat     = malware[0].get("display_name", "unknown") if malware else "unknown"

                for indicator in pulse.get("indicators", []):
                    otx_type = indicator.get("type", "")
                    value    = indicator.get("indicator", "")
                    our_type = TYPE_MAP.get(otx_type)

                    if our_type and value:
                        full_tags = f"{tags},pulse:{pulse_name}"
                        is_new = upsert_ioc(our_type, value, "otx",
                                            tags=full_tags, threat_type=threat)
                        if is_new:
                            new_count += 1

            # Pagination
            url    = data.get("next")
            params = {}  # params already in next URL

        log.info("[OTX] Done. %d new IOCs added.", new_count)
        return new_count

    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 403:
            log.error("[OTX] Invalid API key or forbidden.")
        else:
            log.error("[OTX] HTTP error: %s", e)
        return 0
    except Exception as e:
        log.error("[OTX] Error: %s", e)
        return 0
