"""
enrichment/enricher.py — Enrich IOCs with VirusTotal and AbuseIPDB.

Both have free tiers:
  VirusTotal : 4 requests/min, 500/day  → https://www.virustotal.com/gui/join-us
  AbuseIPDB  : 1000 checks/day          → https://www.abuseipdb.com/register

Call enrich_ioc() for on-demand lookups, or enrich_batch() to
process all unalerted IOCs in the database.
"""

import requests
import time
import logging

log = logging.getLogger(__name__)
TIMEOUT = 15


# ── VirusTotal ────────────────────────────────────────────────────────────────

VT_BASE = "https://www.virustotal.com/api/v3"

def vt_lookup_ip(ip, api_key):
    return _vt_get(f"{VT_BASE}/ip_addresses/{ip}", api_key)

def vt_lookup_domain(domain, api_key):
    return _vt_get(f"{VT_BASE}/domains/{domain}", api_key)

def vt_lookup_url(url_value, api_key):
    import base64
    url_id = base64.urlsafe_b64encode(url_value.encode()).decode().strip("=")
    return _vt_get(f"{VT_BASE}/urls/{url_id}", api_key)

def vt_lookup_hash(hash_value, api_key):
    return _vt_get(f"{VT_BASE}/files/{hash_value}", api_key)

def _vt_get(url, api_key):
    if not api_key:
        return None
    headers = {"x-apikey": api_key}
    try:
        resp = requests.get(url, headers=headers, timeout=TIMEOUT)
        if resp.status_code == 404:
            return {"detections": 0, "total": 0, "verdict": "not found"}
        resp.raise_for_status()
        data  = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) if stats else 0
        return {
            "detections": malicious + suspicious,
            "total":      total,
            "verdict":    "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "clean"),
        }
    except Exception as e:
        log.error("[VT] Error querying %s: %s", url, e)
        return None


# ── AbuseIPDB ─────────────────────────────────────────────────────────────────

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"

def abuseipdb_lookup(ip, api_key, max_age_days=30):
    if not api_key:
        return None
    headers = {"Key": api_key, "Accept": "application/json"}
    params  = {"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": True}
    try:
        resp = requests.get(f"{ABUSEIPDB_BASE}/check", headers=headers,
                            params=params, timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports":    data.get("totalReports", 0),
            "country":          data.get("countryCode", ""),
            "isp":              data.get("isp", ""),
            "domain":           data.get("domain", ""),
            "is_whitelisted":   data.get("isWhitelisted", False),
        }
    except Exception as e:
        log.error("[AbuseIPDB] Error for %s: %s", ip, e)
        return None


# ── Unified enrichment ────────────────────────────────────────────────────────

def enrich_ioc(ioc_type, value, vt_key="", abuseipdb_key="", vt_min=3, abuse_min=50):
    """
    Enrich a single IOC. Returns a summary dict.
    enrichment = {
        "vt": {...} or None,
        "abuse": {...} or None,
        "alert": True/False,
        "reason": "..."
    }
    """
    result = {"vt": None, "abuse": None, "alert": False, "reason": ""}
    reasons = []

    # VirusTotal
    if vt_key:
        vt = None
        if ioc_type == "ip":
            vt = vt_lookup_ip(value, vt_key)
        elif ioc_type == "domain":
            vt = vt_lookup_domain(value, vt_key)
        elif ioc_type == "url":
            vt = vt_lookup_url(value, vt_key)
        elif ioc_type == "hash":
            vt = vt_lookup_hash(value, vt_key)

        result["vt"] = vt
        if vt and vt.get("detections", 0) >= vt_min:
            reasons.append(f"VT: {vt['detections']}/{vt['total']} detections")
            result["alert"] = True

        time.sleep(15)  # Stay within free tier rate limits (4/min)

    # AbuseIPDB (IPs only)
    if abuseipdb_key and ioc_type == "ip":
        abuse = abuseipdb_lookup(value, abuseipdb_key)
        result["abuse"] = abuse
        if abuse and abuse.get("confidence_score", 0) >= abuse_min:
            reasons.append(f"AbuseIPDB: {abuse['confidence_score']}% confidence")
            result["alert"] = True

    result["reason"] = " | ".join(reasons)
    return result


def format_enrichment_summary(ioc_type, value, enrichment):
    """Format enrichment result into a readable string for Telegram."""
    lines = [f"🔍 <b>IOC Enrichment</b>", f"Type: {ioc_type.upper()}", f"Value: <code>{value}</code>"]

    vt = enrichment.get("vt")
    if vt:
        emoji = "🔴" if vt["verdict"] == "malicious" else ("🟡" if vt["verdict"] == "suspicious" else "🟢")
        lines.append(f"{emoji} VirusTotal: {vt['detections']}/{vt['total']} ({vt['verdict']})")

    abuse = enrichment.get("abuse")
    if abuse:
        score = abuse.get("confidence_score", 0)
        emoji = "🔴" if score >= 75 else ("🟡" if score >= 25 else "🟢")
        lines.append(f"{emoji} AbuseIPDB: {score}% | {abuse.get('total_reports')} reports | {abuse.get('country')}")
        if abuse.get("isp"):
            lines.append(f"   ISP: {abuse['isp']}")

    return "\n".join(lines)
