import json
import os
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

RSS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("Heise Security (DACH)", "https://www.heise.de/security/rss/news-atom.xml"),
    ("Golem Security (DACH)", "https://rss.golem.de/rss.php?feed=RSS2.0&tp=sec"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("CyberScoop", "https://cyberscoop.com/feed/"),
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
            entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
            for item in entries[:per_feed]:
                title = (
                    item.findtext("title")
                    or item.findtext("{http://www.w3.org/2005/Atom}title")
                    or ""
                ).strip()
                link = (item.findtext("link") or "").strip()
                if not link:
                    atom_link = item.find("{http://www.w3.org/2005/Atom}link")
                    if atom_link is not None:
                        link = atom_link.attrib.get("href", "").strip()
                pub = (
                    item.findtext("pubDate")
                    or item.findtext("{http://www.w3.org/2005/Atom}updated")
                    or ""
                ).strip()
                desc = (
                    item.findtext("description")
                    or item.findtext("{http://www.w3.org/2005/Atom}summary")
                    or ""
                ).strip()[:450]
                if title:
                    items.append({"source": source, "title": title, "url": link, "date": pub, "snippet": desc})
        except Exception as e:
            print(f"Skipping {source}: {e}")
    return items

def get_available_models():
    if not GEMINI_API_KEY:
        raise RuntimeError("GEMINI_API_KEY secret is missing or empty!")
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={GEMINI_API_KEY}"
    req = urllib.request.Request(url, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        models = []
        for m in data.get("models", []):
            if "generateContent" in m.get("supportedGenerationMethods", []):
                name = m.get("name", "").replace("models/", "")
                if "flash" in name or "pro" in name:
                    models.append(name)
        preferred = [
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-3-flash-preview",
            "gemini-2.5-pro",
            "gemini-2.0-flash",
        ]
        ordered = [p for p in preferred if p in models] + [m for m in models if m not in preferred]
        return ordered or ["gemini-2.5-flash"]

def call_gemini(kev_items, news_items):
    prompt = f"""
You are a senior Threat Intelligence & Cloud Security analyst building a daily executive threat board.
Analyze the latest CISA KEV entries and security news items below and output ONLY valid JSON matching this exact schema (translate any German DACH headlines/summaries into clear English):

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
    candidates = get_available_models()
    last_err = None
    for model in candidates[:5]:
        print(f"Trying Gemini model: {model}")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_API_KEY}"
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
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                text = result["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(text)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            print(f"Model {model} failed ({e.code}): {body[:300]}")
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
