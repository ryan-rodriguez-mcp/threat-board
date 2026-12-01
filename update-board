import json
import os
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]

RSS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("CERT.at (Austria)", "https://www.cert.at/en/warnings/feed.rss"),
    ("ENISA / EU Cyber", "https://www.enisa.europa.eu/news/enisa-news/RSS"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

def fetch_url(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "ThreatBoardBot/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")

def get_cisa_kev(limit=15):
    raw = fetch_url("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    data = json.loads(raw)
    vulns = sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)
    return vulns[:limit]

def get_rss_items(per_feed=8):
    items = []
    for source, url in RSS_FEEDS:
        try:
            xml_text = fetch_url(url)
            root = ET.fromstring(xml_text)
            for item in root.findall(".//item")[:per_feed]:
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub = (item.findtext("pubDate") or "").strip()
                desc = (item.findtext("description") or "").strip()[:450]
                if title:
                    items.append({"source": source, "title": title, "url": link, "date": pub, "snippet": desc})
        except Exception as e:
            print(f"Skipping {source}: {e}")
    return items

def call_gemini(kev_items, news_items):
    prompt = f"""
You are a senior Threat Intelligence & Cloud Security analyst building a daily executive threat board.
Analyze the latest CISA KEV entries and security news items below and output ONLY valid JSON matching this exact schema:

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
      "title": "Concise headline",
      "summary": "2-3 sentence factual briefing",
      "why_it_matters": "1-2 sentences on operational or cloud security impact",
      "what_to_do": "1-2 sentences of concrete defensive or hunting steps",
      "source": "Source name",
      "url": "https://..."
    }}
  ]
}}

Rules:
- Include 12 to 18 prioritized vulnerabilities (include all relevant CISA KEV entries plus major cloud/enterprise CVEs from the news).
- Assign P1 to actively exploited internet-facing, cloud/identity, RMM, or CVSS >= 9.0 KEV items.
- Include 15 to 22 stories distributed across "critical" (top global & cloud/identity threats), "europe" (DACH, Austria, EU incidents & NIS2/GDPR actions), and "healthcare" (hospitals, pharma, medtech).
- Keep all URLs accurate from the provided inputs.

CISA KEV DATA:
{json.dumps(kev_items)}

RECENT SECURITY NEWS:
{json.dumps(news_items)}
"""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"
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
    with urllib.request.urlopen(req, timeout=90) as resp:
        result = json.loads(resp.read().decode("utf-8"))
        text = result["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)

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
