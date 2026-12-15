import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

GEMINI_API_KEY = os.environ["GEMINI_API_KEY"]
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")  # optional: raises the NVD rate limit

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ---- "Critical, not yet in KEV" tier ----------------------------------------
WATCH_DAYS = 10        # look back this many days of newly published CVEs
WATCH_MIN_CVSS = 9.0   # highest CVSS (v4.0 / v3.1 / v3.0, NVD or CNA/ADP score) must reach this
WATCH_LIMIT = 25       # max rows in the table
# Only CVEs whose description mentions one of these terms are shown.
# Edit to match what you actually run. Empty list = no vendor filter.
WATCHLIST = [
    # Microsoft & cloud
    "Microsoft", "Azure", "Entra ID", "Exchange Server", "SharePoint", "SQL Server", ".NET Framework", "ASP.NET", "Hyper-V",
    # Web, OS & databases
    "Apache HTTP Server", "Tomcat", "nginx", "OpenSSL", "OpenSSH", "Linux kernel", "Red Hat",
    "PostgreSQL", "Oracle Database",
    # Network & edge
    "Fortinet", "FortiOS", "FortiGate", "Cisco", "Palo Alto", "PAN-OS", "F5", "BIG-IP", "Citrix",
    "NetScaler", "Ivanti", "SonicWall", "Check Point",
    # Virtualization & backup
    "VMware", "vCenter", "ESXi", "Veeam",
    # Dev & collaboration
    "Jenkins", "GitLab", "TeamCity", "Confluence", "Jira",
    # Security & mail
    "CrowdStrike", "Microsoft Defender", "Proofpoint", "Barracuda",
]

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


def fetch_url(url, timeout=15, headers=None):
    h = {"User-Agent": "Mozilla/5.0 ThreatBoardBot/1.0"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def to_ddmmyyyy(value):
    try:
        return datetime.fromisoformat((value or "")[:10]).strftime("%d.%m.%Y")
    except ValueError:
        return value or "-"


# ---- CISA KEV ---------------------------------------------------------------
def get_cisa_kev():
    """Full KEV catalog, newest first."""
    data = json.loads(fetch_url(KEV_URL, timeout=30))
    return sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)


def enforce_kev_facts(vulns, kev_by_id):
    """Overwrite KEV-derived fields with catalog data instead of trusting the model.
    A KEV listing means CISA has evidence of active exploitation, so exploited = Yes."""
    for v in vulns:
        entry = kev_by_id.get((v.get("cve") or "").strip().upper())
        if entry:
            v["kev"] = "Yes"
            v["exploited"] = "Yes"
            v["kev_due"] = to_ddmmyyyy(entry.get("dueDate", ""))
            v["ransomware"] = "Yes" if entry.get("knownRansomwareCampaignUse") == "Known" else "No"
        else:
            v["kev"] = "No"
            v["kev_due"] = "-"
    return vulns


# ---- NVD: critical CVEs not (yet) in KEV ------------------------------------
def get_nvd_recent(days=WATCH_DAYS, max_pages=10):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    pause = 1 if NVD_API_KEY else 6.5  # public limit is 5 requests / 30 s without a key
    out, start_index = [], 0
    for _ in range(max_pages):
        params = urllib.parse.urlencode({
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
            "resultsPerPage": 2000,
            "startIndex": start_index,
        }, safe=":")
        data = json.loads(fetch_url(f"{NVD_URL}?{params}", timeout=90, headers=headers))
        batch = data.get("vulnerabilities", [])
        out.extend(batch)
        start_index += len(batch)
        if not batch or start_index >= data.get("totalResults", 0):
            break
        time.sleep(pause)
    return out


def best_cvss(metrics):
    """Highest base score across v4.0 / v3.1 / v3.0, primary or secondary (CNA, CISA-ADP)."""
    best = None
    for key, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)) and (best is None or score > best[0]):
                best = (float(score), label)
    return best


def matches_watchlist(text):
    if not WATCHLIST:
        return True
    return any(re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text, re.I) for term in WATCHLIST)


def get_critical_candidates(kev_by_id):
    try:
        raw = get_nvd_recent()
    except Exception as e:
        print(f"NVD lookup failed, watchlist will be empty: {e}")
        return []

    candidates = []
    for item in raw:
        c = item.get("cve", {})
        cve_id = (c.get("id") or "").upper()
        # "Deferred" = NVD will not analyze it (mostly consumer IoT); skip as noise
        if not cve_id or cve_id in kev_by_id or c.get("vulnStatus") in ("Rejected", "Deferred"):
            continue
        desc = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        best = best_cvss(c.get("metrics", {}))
        if not best or best[0] < WATCH_MIN_CVSS or not matches_watchlist(desc):
            continue
        refs = c.get("references", [])
        advisory = next((r.get("url", "") for r in refs if "Vendor Advisory" in r.get("tags", [])),
                        refs[0].get("url", "") if refs else "")
        candidates.append({
            "cve": cve_id,
            "cvss": best[0],
            "cvss_version": best[1],
            "published": c.get("published", ""),
            "nvd_status": c.get("vulnStatus", ""),
            "description": desc[:600],
            "advisory_url": advisory,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    candidates.sort(key=lambda x: (x["cvss"], x["published"]), reverse=True)
    print(f"NVD: {len(raw)} CVEs published in last {WATCH_DAYS} days, "
          f"{len(candidates)} critical watchlist matches not in KEV.")
    return candidates[:WATCH_LIMIT]


def build_watchlist(candidates, llm_rows):
    """Facts (CVE, CVSS, dates, links) come from NVD; the model only adds readable text."""
    by_cve = {(r.get("cve") or "").strip().upper(): r for r in (llm_rows or [])}
    rows = []
    for c in candidates:
        r = by_cve.get(c["cve"], {})
        rows.append({
            "cve": c["cve"],
            "title": r.get("title") or c["description"].split(". ")[0][:120],
            "vendor": r.get("vendor", ""),
            "product": r.get("product") or "-",
            "platform": r.get("platform") or "Applications",
            "cvss": c["cvss"],
            "cvss_version": c["cvss_version"],
            "published": to_ddmmyyyy(c["published"]),
            "nvd_status": c["nvd_status"],
            "patch": r.get("patch") or "Unknown",
            "what_to_do": r.get("what_to_do") or "Check the vendor advisory and confirm whether the product is deployed.",
            "url": c["url"],
            "advisory_url": c["advisory_url"],
        })
    return rows


# ---- RSS --------------------------------------------------------------------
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


# ---- Gemini -----------------------------------------------------------------
def get_candidate_models():
    preferred = [
        "gemini-flash-latest",
        "gemini-3-flash-preview",
        "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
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


def call_gemini(kev_items, news_items, watch_items):
    prompt = f"""
You are a senior Threat Intelligence & Cloud Security analyst building a daily executive threat board for a team based in Austria / Europe.
Analyze the latest CISA KEV entries, the NVD critical candidates and the security news items below and output ONLY valid JSON matching this exact schema:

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
  "watchlist": [
    {{
      "cve": "CVE-XXXX-XXXXX (copied exactly from NVD CRITICAL CANDIDATES)",
      "title": "Short issue headline",
      "vendor": "Vendor name",
      "product": "Affected product & versions",
      "platform": "Windows|Microsoft 365|Azure & Entra|Linux|Network & edge|Virtualization|Applications|Endpoints & mobile",
      "patch": "Available|Partial|None|Unknown",
      "what_to_do": "Concrete remediation or mitigation (max 18 words)"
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
- Every CISA KEV entry is confirmed as actively exploited: set "exploited" to "Yes" and "kev" to "Yes" for them.
- Assign P1 to actively exploited internet-facing, cloud/identity, RMM, or CVSS >= 9.0 KEV items.
- Output exactly one "watchlist" entry for each item in NVD CRITICAL CANDIDATES, using the same CVE ID. Do not add CVEs that are not in that list, and do not put those CVEs into "vulnerabilities". Base product, patch and what_to_do on the description and the news items; use "Unknown" for patch if unsure.
- Populate 8 to 10 cards in section "critical" (major global, cloud & identity, ransomware, and critical vulnerability developments).
- Populate 8 to 10 cards in section "europe" (ONLY incidents, threats, CERT/BSI advisories, or NIS2/GDPR regulation affecting Austria, Germany, DACH, UK, or the EU—never US-only stories).
- Populate 8 to 10 cards in section "healthcare" (ONLY attacks on hospitals, health insurers, pharma, clinics, or medical-device/medtech vulnerabilities—never schools or universities like Turnitin).
- Use accurate URLs directly from the provided inputs.

CISA KEV DATA:
{json.dumps(kev_items)}

NVD CRITICAL CANDIDATES (CVSS >= {WATCH_MIN_CVSS}, not in KEV):
{json.dumps(watch_items)}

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
                with urllib.request.urlopen(req, timeout=240) as resp:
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
    kev_all = get_cisa_kev()
    kev_by_id = {(v.get("cveID") or "").upper(): v for v in kev_all}
    kev_recent = kev_all[:15]
    news = get_rss_items(10)
    watch = get_critical_candidates(kev_by_id)
    print(f"Fetched {len(kev_recent)} KEV entries, {len(watch)} NVD critical candidates and {len(news)} news items.")

    board_data = call_gemini(kev_recent, news, watch)

    watch_ids = {c["cve"] for c in watch}
    vulns = [v for v in board_data.get("vulnerabilities", [])
             if (v.get("cve") or "").strip().upper() not in watch_ids]
    board_data["vulnerabilities"] = enforce_kev_facts(vulns, kev_by_id)
    board_data["watchlist"] = build_watchlist(watch, board_data.get("watchlist"))
    board_data["watchlist_days"] = WATCH_DAYS
    board_data["watchlist_min_cvss"] = WATCH_MIN_CVSS
    board_data["updated_at"] = datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC")

    with open("data.json", "w", encoding="utf-8") as f:
        json.dump(board_data, f, indent=2, ensure_ascii=False)
    print("Updated data.json successfully.")


if __name__ == "__main__":
    main()
