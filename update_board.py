import json
import os
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]

RSS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("CyberScoop", "https://cyberscoop.com/feed/"),
    ("Heise Security (DACH)", "https://www.heise.de/security/rss/news-atom.xml"),
    ("Golem Security (DACH)", "https://rss.golem.de/rss.php?feed=ATOM1.0&ms=security"),
    ("Der Standard Netzpolitik (AT)", "https://www.derstandard.at/rss/web"),
    ("Futurezone Security (AT)", "https://futurezone.at/xml/rss"),
    ("EU & NIS2 Cyber News", "https://news.google.com/rss/search?q=(cyberattack+OR+ransomware+OR+breach+OR+NIS2+OR+CERT)+(Austria+OR+Germany+OR+Europe+OR+EU)&hl=en-US&gl=US&ceid=US:en"),
    ("HIPAA Journal (Healthcare)", "https://www.hipaajournal.com/feed/"),
    ("Healthcare & Medtech Cyber", "https://news.google.com/rss/search?q=(hospital+OR+healthcare+OR+medtech+OR+%22medical+device%22)+(cyberattack+OR+ransomware+OR+breach+OR+vulnerability)&hl=en-US&gl=US&ceid=US:en"),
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

def strip_ns(tag):
    return tag.split("}", 1)[-1] if "}" in tag else tag

def get_rss_items(per_feed=10):
    items = []
    for source, url in RSS_FEEDS:
        try:
            xml_text = fetch_url(url)
            root = ET.fromstring(xml_text)
            entries = [el for el in root.iter() if strip_ns(el.tag) in ("item", "entry")][:per_feed]
            for entry in entries:
                title, link, pub, desc = "", "", "", ""
                for child in entry:
                    tag = strip_ns(child.tag)
                    if tag == "title" and child.text:
                        title = child.text.strip()
                    elif tag == "link":
                        if child.attrib.get("href"):
                            link = child.attrib["href"].strip()
                        elif child.text:
                            link = child.text.strip()
                    elif tag in ("pubDate", "published", "updated") and child.text:
                        pub = child.text.strip()
                    elif tag in ("description", "summary", "content") and child.text and not desc:
                        desc = child.text.strip()[:450]
                if title:
                    items.append({
                        "source": source,
                        "title": title,
                        "url": link,
                        "date": pub,
                        "snippet": desc
                    })
        except Exception as e:
            print(f"Skipping {source}: {e}")
    return items

def get_candidate_models():
    preferred = [
        "gemini-flash-latest",
        "gemini-2.5-flash-lite",
        "gemini-3-flash-preview",
        "gemini-2.0-flash",
    ]
    blocked_keywords = ("tts", "image", "embedding", "aqa", "robotics", "computer-use", "deep-research")
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models?key={GEMINI_API_KEY}"
        data = json.loads(fetch_url(url))
        available = []
        for m in data.get("models", []):
            name = m.get("name", "").replace("models/", "")
            methods = m.get("supportedGenerationMethods", [])
            if "generateContent" in methods and "gemini" in name:
                if not any(bad in name for bad in blocked_keywords):
                    available.append(name)
        ordered = [m for m in preferred if m in available]
        for m in available:
            if m not in ordered and ("flash" in m or "pro" in m):
                ordered.append(m)
        if ordered:
            return ordered[:5]
    except Exception as e:
        print(f"Model list lookup warning: {e}")
    return preferred

def call_gemini(kev_items, news_items):
    prompt = f"""
You are a senior Threat Intelligence & Cloud Security analyst building a daily executive threat board for a team based in Austria / Europe.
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
      "title": "Concise English headline",
      "summary": "2-3 sentence factual briefing in English",
      "why_it_matters": "1-2 sentences on operational or cloud security impact",
      "what_to_do": "1-2 sentences of concrete defensive or hunting steps",
      "source": "Source name",
      "url": "https://..."
    }}
  ]
}}

Strict Rules:
- Output ALL titles and text in clear English (translate German headlines from Heise, Golem, Der Standard, Futurezone into English).
- Include 14 to 18 prioritized vulnerabilities (all relevant CISA KEV entries + major enterprise/cloud CVEs).
- Assign P1 to actively exploited internet-facing, cloud/identity, RMM, or CVSS >= 9.0 KEV items.
- Populate 8 to 10 cards in section "critical" (major global, cloud & identity, ransomware, and critical vulnerability developments).
- Populate 8 to 10 cards in section "europe" (ONLY incidents, threats, CERT/BSI advisories, or NIS2/GDPR regulation affecting Austria, Germany, DACH, UK, or the EU—never US-only stories).
- Populate 8 to 10 cards in section "healthcare" (ONLY attacks on hospitals, health insurers, pharma, clinics, or medical-device/medtech vulnerabilities—never schools or universities like Turnitin).
- Use accurate URLs directly from the provided inputs.

CISA KEV DATA:
{json.dumps(kev_items)}

RECENT SECURITY NEWS:
{json.dumps(news_items)}
"""
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2}
    }
    models = get_candidate_models()
    last_err = None
    for model in models:
        for attempt in range(2):
            try:
                print(f"Trying Gemini model: {model} (attempt {attempt + 1})")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_API_KEY}"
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
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:250]
                print(f"Model {model} failed ({e.code}): {body}")
                last_err = e
                if e.code in (429, 503) and attempt == 0:
                    time.sleep(8)
                    continue
                break
            except Exception as e:
                print(f"Model {model} error: {e}")
                last_err = e
                break
    raise RuntimeError(f"All Gemini models failed. Last error: {last_err}")

def main():
    kev = get_cisa_kev(15)
    news = get_rss_items(10)
    print(f"Fetched {len(kev)} KEV entries and {len(news)} news items.")
    board_data = call_gemini(kev, news)
    board_data["updated_at"] = datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC")
    with open("data.json", "w", encoding="utf-8") as f:
        json.dump(board_data, f, indent=2, ensure_ascii=False)
    print("Updated data.json successfully.")

if __name__ == "__main__":
    main()
