"""Fetch and normalize public NVD CVE records. No asset scanning."""
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def severity(score):
    if score >= 9: return "CRITICAL"
    if score >= 7: return "HIGH"
    if score >= 4: return "MEDIUM"
    if score > 0: return "LOW"
    return "NONE"

def normalize(payload):
    records = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        code = cve.get("id", "")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", code) or len(code) > 30:
            continue
        if cve.get("vulnStatus", "").lower() == "rejected":
            continue
        metrics = cve.get("metrics", {})
        score = None
        # Prefer newer CVSS versions; never treat an absent score as zero.
        for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = sorted(metrics.get(version, []), key=lambda m: m.get("type") != "Primary")
            for entry in entries:
                raw = entry.get("cvssData", {}).get("baseScore")
                if isinstance(raw, (int, float)) and not isinstance(raw, bool) and 0 <= raw <= 10:
                    score = round(raw, 1)
                    break
            if score is not None:
                break
        if score is None:
            continue
        title = next((d["value"] for d in cve.get("descriptions", [])
                      if d.get("lang") == "en" and d.get("value")), code)
        # Oracle schema VARCHAR2(200) may use bytes; retain valid UTF-8.
        title = " ".join(title.split()).encode("utf-8")[:200].decode("utf-8", "ignore")
        records.append({"reference_code": code, "title": title,
                        "cvss_score": score, "severity": severity(score)})
    return records

def fetch_cves(cve_id=""):
    if cve_id:
        cve_id = cve_id.strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            raise ValueError("Enter a valid CVE ID, for example CVE-2024-3094.")
        params = {"cveId": cve_id}
    else:
        now = datetime.now(timezone.utc)
        params = {"pubStartDate": (now-timedelta(days=7)).isoformat(timespec="milliseconds"),
                  "pubEndDate": now.isoformat(timespec="milliseconds"),
                  "resultsPerPage": 30}
    request = Request(API + "?" + urlencode(params), headers={"User-Agent": "CVMS-classroom-demo/1.0"})
    with urlopen(request, timeout=15) as response:
        payload = json.loads(response.read(10_000_000))
    return normalize(payload)
