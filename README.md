# 🛡️ Threat Intelligence Aggregator

A lightweight, automated threat intelligence pipeline that collects IOCs, monitors threat feeds, watches paste sites for brand mentions, and delivers real-time alerts via Telegram.

Built for security analysts who want to **wake up to intelligence, not a checklist**.

---

## 📸 Screenshots

| Terminal Output | IOC Database | Telegram Alerts |
|---|---|---|
| ![Terminal](screenshots/terminal.png) | ![Database](screenshots/database.png) | ![Telegram](screenshots/telegram.png) |

---

## ⚡ Features

- **IOC Collection** — Pulls fresh malicious URLs, botnet C2 IPs, and malware hashes from abuse.ch sources automatically
- **Threat Feed Monitoring** — Parses 6 threat intelligence RSS feeds and scores articles for sector relevance against your configured keywords
- **Paste Site Surveillance** — Monitors paste sites for brand names, domain mentions, and custom keywords
- **AlienVault OTX Integration** — Pulls subscribed threat pulses and extracts all IOCs (free account)
- **IOC Enrichment** — Optional VirusTotal and AbuseIPDB enrichment with risk scoring
- **Telegram Alerts** — Real-time notifications with IOC type, source, threat classification, and risk context
- **SQLite Storage** — All data stored locally in a structured database ready for querying and pivoting
- **Scheduled Monitoring** — Runs continuously on a configurable schedule

---

## 📡 Data Sources

| Source | Data Type | API Key Required |
|---|---|---|
| [URLhaus](https://urlhaus.abuse.ch) | Malicious URLs & hosts | ❌ None |
| [Feodo Tracker](https://feodotracker.abuse.ch) | Botnet C2 IPs (Emotet, QakBot, Dridex) | ❌ None |
| [MalwareBazaar](https://bazaar.abuse.ch) | Malware file hashes | ❌ None |
| RSS Feeds (6 sources) | Threat intel articles | ❌ None |
| [psbdmp.ws](https://psbdmp.ws) | Paste site keyword monitoring | ❌ None |
| [AlienVault OTX](https://otx.alienvault.com) | Threat pulses + IOCs | ✅ Free account |
| [VirusTotal](https://www.virustotal.com) | IOC reputation & detections | ✅ Free account |
| [AbuseIPDB](https://www.abuseipdb.com) | IP abuse confidence scoring | ✅ Free account |

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/yourusername/threat-intel-aggregator.git
cd threat-intel-aggregator
pip install -r requirements.txt
```

### 2. Set Up Telegram Bot

1. Open Telegram → search **@BotFather** → send `/newbot`
2. Follow the prompts and copy your **bot token**
3. Send any message to your new bot
4. Visit `https://api.telegram.org/bot<TOKEN>/getUpdates` and find `"chat":{"id": XXXXXX}`
5. That's your **chat ID**

### 3. Configure

Edit `config.yaml`:

```yaml
telegram:
  bot_token: "123456:ABC-your-token-here"
  chat_id: "123456789"

keywords:
  - "your-org-name"
  - "your-domain.com"
```

### 4. Run

```bash
# Run all collectors once (good for testing)
python main.py --once

# Run continuously on schedule
python main.py

# Dispatch pending alerts only
python main.py --alerts

# Send daily digest summary
python main.py --digest
```

---

## ⚙️ Configuration

All configuration lives in `config.yaml`:

```yaml
# Keywords monitored across paste sites, feeds, and IOC data
keywords:
  - "your-org-name"
  - "your-domain.com"

# Financial sector context keywords for relevance scoring
sector_keywords:
  - "fintech"
  - "account takeover"
  - "credential stuffing"
  - "infostealer"

# API keys — leave blank to skip that source
api_keys:
  virustotal: ""
  abuseipdb:  ""
  otx:        ""

# Schedule (minutes between each run)
schedule:
  abuse_ch:      60
  rss_feeds:     30
  paste_monitor: 20
  otx:           120
  daily_digest:  480
```

---

## 🗄️ Database

All data is stored in `ti_aggregator.db` (SQLite). Open with [DB Browser for SQLite](https://sqlitebrowser.org/) to query and pivot.

**Useful queries:**

```sql
-- All botnet C2 IPs from Feodo
SELECT * FROM iocs WHERE source='feodo' ORDER BY first_seen DESC;

-- Unalerted IOCs
SELECT * FROM iocs WHERE alerted=0 ORDER BY first_seen DESC;

-- Brand mentions on paste sites
SELECT * FROM paste_hits ORDER BY found_at DESC;

-- Relevant threat intel articles
SELECT title, source, url FROM feed_items
WHERE relevant=1 ORDER BY found_at DESC;
```

---

## 📁 Project Structure

```
threat_intel_aggregator/
├── config.yaml              # Configuration — edit this first
├── main.py                  # Orchestrator and scheduler
├── db.py                    # SQLite database layer
├── collectors/
│   ├── abuse_ch.py          # URLhaus, Feodo, MalwareBazaar
│   ├── rss_monitor.py       # Threat intel RSS feed monitoring
│   ├── paste_monitor.py     # Paste site keyword surveillance
│   └── otx.py               # AlienVault OTX pulse collection
├── enrichment/
│   └── enricher.py          # VirusTotal + AbuseIPDB enrichment
└── alerting/
    └── telegram_alert.py    # Telegram Bot alert dispatcher
```

---

## 🔧 Extending

To add a new intelligence source, create a file in `collectors/`, call `upsert_ioc()` or `insert_feed_item()` from `db.py`, and register it in `main.py`. The modular design makes it straightforward to plug in new feeds, APIs, or alerting channels.

---

## 📋 Requirements

- Python 3.9+
- See `requirements.txt`

---

## ⚠️ Disclaimer

This tool is intended for legitimate threat intelligence and security monitoring purposes only. Ensure you have appropriate authorisation before monitoring any infrastructure. The author assumes no responsibility for misuse.

---

## 📜 License

MIT License
