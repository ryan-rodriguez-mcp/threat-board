import json
import os
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]

RSS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "global"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "global"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek", "global"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "global"),
    ("CyberScoop", "https://cyberscoop.com/feed/", "global"),
    ("Heise Security (DACH)", "https://www.heise.de/security/rss/news-atom.xml", "europe"),
    ("Golem Security (DACH)", "https://rss.golem.de/rss.php?feed=ATOM1.0&ms=security", "europe"),
    ("EU & Austria Cyber (Google News)", "https://news.google.com/rss/search?q=(Austria+OR+Oesterreich+OR+EU+OR+NIS2+OR+ENISA+OR+CERT.at)+(cyberattack+OR+ransomware+OR+breach+OR+vulnerability)&hl=en-US&gl=AT&ceid=AT:en", "europe"),
    ("Healthcare Cyber (Google News)", "https://news.google.com/rss/search?q=(hospital+OR+healthcare+OR+medtech+OR+%22medical+device%22)+(ransomware+OR+%22data+breach%22+OR+cyberattack+OR+vulnerability)&hl=en-US&gl=US&ceid=US:en", "healthcare"),
    ("Health Sector Security (HIPAA Journal)", "https://www.hipaajournal.com/feed/", "healthcare"),
]

def fetch_url(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 ThreatBoardBot/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")

def get_cisa_kev(limit=15):
    raw = fetch_url("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    data = json.loads(raw)
    vulns = sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)
    return vulns[:limit]

def parse_feed(xml_text, source, tag, limit):
    root = ET.fromstring(xml_text)
    items = []
    # Standard RSS <item>
    for item in root.findall(".//item")[:limit]:
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub = (item.findtext("pubDate") or "").strip()
        desc = (item.findtext("description") or "").strip()[:350]
        if title:
            items.append({"source": source, "feed_group": tag, "title": title, "url": link, "date": pub, "snippet": desc})
    # Atom <entry>
    if not items:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        for entry in root.findall(".//atom:entry", ns)[:limit]:
            title = (entry.findtext("atom:title", default="", namespaces=ns) or "").strip()
            link_el = entry.find("atom:link", ns)
            link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
            pub = (entry.findtext("atom:updated", default="", namespaces=ns) or "").strip()
            desc = (entry.findtext("atom:summary", default="", namespaces=ns) or "").strip()[:350]
            if title:
                items.append({"source": source, "feed_group": tag, "title": title, "url": link, "date": pub, "snippet": desc})
    return items

def get_rss_items(per_feed=8):
    items = []
    for source, url, tag in RSS_FEEDS:
        try:
            xml_text = fetch_url(url)
            items.extend(parse_feed(xml_text, source, tag, per_feed))
        except Exception as e:
            print(f"Skipping {source}: {e}")
    return items

def discover_gemini_models():
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={GEMINI_API_KEY}"
    req = urllib.request.Request(url, headers={"User-Agent": "ThreatBoardBot/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    available = []
    for m in data.get("models", []):
        name = m.get("name", "").replace("models/", "")
        methods = m.get("supportedGenerationMethods", [])
        if "generateContent" in methods and "gemini" in name:
            available.append(name)
    preferred = ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-flash-latest", "gemini-2.5-pro"]
    ordered = [m for m in preferred if m in available] + [m for m in available if m not in preferred]
    return ordered or ["gemini-2.5-flash"]

def call_gemini(kev_items, news_items):
    prompt = f"""
You are a senior Threat Intelligence & Cloud Security analyst building a daily executive threat board for a security team based in Austria / EU.
Analyze the CISA KEV entries and security news items below and output ONLY valid JSON matching this exact schema:

{{
  "vulnerabilities": [
    {{
      "priority": "P1|P2|P3|P4",
      "title": "Short issue headline",
      "cve": "CVE-XXXX-XXXXX or No CVE",
      "vendor": "Vendor name",
      "product": "Affected product & version",
      "platform": "Windows|Microsoft 365|Azure & Entra|Linux|Network & edge|Virtualization|Applications|Endpoints & mobile",
      "cvss": 9.8,
      "zero_day": true,
      "exploited": "Yes|No",
      "kev": "Yes|No",
      "kev_due": "DD.MM.YYYY or -",
      "patch": "Available|Partial|None",
      "what_to_do": "Concrete remediation & hunting action (max 18 words)",
      "source": "Source name",
      "url": "https://..."
    }}
  ],
  "stories": [
    {{
      "section": "critical|europe|healthcare",
      "severity": "CRITICAL|HIGH|NOTABLE",
      "category": "Cloud & identity|Vulnerabilities|Windows|Linux|Healthcare & medtech|Breaches & ransomware|Threat actors & malware|Europe & Austria",
      "date": "DD Mon YYYY",
      "title": "Concise English headline (translate German DACH headlines into clear English)",
      "summary": "2-3 sentence factual briefing",
      "why_it_matters": "1-2 sentences on operational or cloud security impact",
      "what_to_do": "1-2 sentences of concrete defensive or hunting steps",
      "source": "Source name",
      "url": "https://..."
    }}
  ]
}}

STRICT QUOTA & SECTION RULES:
1. "vulnerabilities": Include 14 to 18 prioritized vulnerabilities (all recent CISA KEV entries plus major enterprise/cloud CVEs).
2. "stories": Include 22 to 26 total stories balanced across ALL THREE sections:
   - At least 8 stories with `"section": "critical"` (major global breaches, cloud/identity attacks, zero-days).
   - At least 7 stories with `"section": "europe"` (sourced from DACH/Heise/Golem/EU/Austria feeds; translate German summaries into clean English and focus on Austria, Germany, EU, NIS2, ENISA, or European orgs).
   - At least 7 stories with `"section": "healthcare"` (sourced from healthcare/medtech/HIPAA feeds; focus on hospitals, health networks, pharma, and medical devices).
3. Keep all URLs exact from the provided inputs.

CISA KEV DATA:
{json.dumps(kev_items)}

RECENT SECURITY NEWS:
{json.dumps(news_items)}
"""
    models = discover_gemini_models()
    last_err = None
    for model_name in models[:4]:
        try:
            print(f"Trying Gemini model: {model_name}")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={GEMINI_API_KEY}"
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2}
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                text = result["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(text)
        except Exception as e:
            print(f"Model {model_name} failed: {e}")
            last_err = e
    raise RuntimeError(f"All Gemini models failed. Last error: {last_err}")

def main():
    kev = get_cisa_kev(15)
    news = get_rss_items(8)
    board_data = call_gemini(kev, news)
    board_data["updated_at"] = datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC")
    with open("data.json", "w", encoding="utf-8") as f:
        json.dump(board_data, f, indent=2, ensure_ascii=False)
    print("Updated data.json successfully.")

if __name__ == "__main__":
    main()
