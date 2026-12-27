import json
import os
from contextlib import closing
from pathlib import Path
from flask import Flask, abort, flash, redirect, render_template, request, send_from_directory, url_for
from db import (
    MODE,
    TABLES,
    add,
    connect,
    execute,
    import_cves,
    initialize,
    remove_asset,
    remove_finding,
    remove_installation,
    remove_remediation,
    remove_software,
    remove_vulnerability,
    rows,
)
from importer import fetch_cves, severity

STATUSES = ("OPEN", "IN_PROGRESS", "RESOLVED")
ROOT = Path(__file__).resolve().parent

app = Flask(__name__)
app.secret_key = os.urandom(32)
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]


@app.before_request
def local_posts():
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
        abort(403)


def value(name, limit):
    data = request.form.get(name, "").strip()
    if not data or len(data.encode("utf-8")) > limit:
        raise ValueError(f"{name.replace('_', ' ').title()} is required (max {limit} bytes).")
    return data


def id_value(name):
    raw = request.form.get(name, "").strip()
    try:
        number = int(raw)
    except ValueError as exc:
        raise ValueError("Select a valid record.") from exc
    if number < 1:
        raise ValueError("Select a valid record.")
    return number


def score_value(name):
    raw = request.form.get(name, "").strip()
    try:
        score = round(float(raw), 1)
    except ValueError as exc:
        raise ValueError("Enter a CVSS score between 0.0 and 10.0.") from exc
    if not (0.0 <= score <= 10.0):
        raise ValueError("CVSS score must be between 0.0 and 10.0.")
    return score


def safe_redirect(default_endpoint, anchor=""):
    target = request.form.get("next", "").strip()
    if target.startswith("/") and not target.startswith("//"):
        return redirect(target)
    return redirect(url_for(default_endpoint) + anchor)


def load_context():
    with closing(connect()) as db:
        data = {t: rows(db, f"SELECT * FROM {t}") for t in TABLES}
    lookup = {
        t: {r[key]: r for r in data[t]}
        for t, key in (
            ("asset", "asset_id"),
            ("software", "software_id"),
            ("vulnerability", "vulnerability_id"),
            ("finding", "finding_id"),
        )
    }
    findings = data["finding"]
    total_findings = len(findings)
    unresolved = sum(f["status"] != "RESOLVED" for f in findings)
    resolved = total_findings - unresolved
    urgent = sum(f["priority"] == "URGENT" and f["status"] != "RESOLVED" for f in findings)
    resolution_rate = round((resolved / total_findings) * 100) if total_findings else 0

    sev_counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")}
    cvss_buckets = [0, 0, 0, 0]
    for v in data["vulnerability"]:
        sev = (v.get("severity") or "NONE").upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        score = v.get("cvss_score")
        if score is not None:
            if score >= 9.0:
                cvss_buckets[3] += 1
            elif score >= 7.0:
                cvss_buckets[2] += 1
            elif score >= 4.0:
                cvss_buckets[1] += 1
            else:
                cvss_buckets[0] += 1

    status_priority = {
        s: {
            "URGENT": sum(1 for f in findings if f["status"] == s and f["priority"] == "URGENT"),
            "NORMAL": sum(1 for f in findings if f["status"] == s and f["priority"] != "URGENT"),
        }
        for s in STATUSES
    }

    nodes = []
    links = []
    for a in data["asset"]:
        nodes.append({
            "id": f"asset-{a['asset_id']}",
            "label": a["asset_name"],
            "sub": a["asset_type"],
            "group": "asset",
        })
    for s in data["software"]:
        nodes.append({
            "id": f"sw-{s['software_id']}",
            "label": s["product_name"],
            "sub": s["vendor"],
            "group": "software",
        })
    for inst in data["asset_software"]:
        links.append({
            "source": f"asset-{inst['asset_id']}",
            "target": f"sw-{inst['software_id']}",
            "kind": "installed",
            "label": f"v{inst['installed_version']}",
        })
    linked_vulns = set()
    for f in findings:
        vid = f["vulnerability_id"]
        v = lookup["vulnerability"].get(vid)
        if not v:
            continue
        if vid not in linked_vulns:
            linked_vulns.add(vid)
            nodes.append({
                "id": f"vuln-{vid}",
                "label": v["reference_code"],
                "sub": f"{v['severity']} ({v['cvss_score'] if v['cvss_score'] is not None else '—'})",
                "group": "vulnerability",
                "severity": (v.get("severity") or "NONE").lower(),
            })
        links.append({
            "source": f"asset-{f['asset_id']}",
            "target": f"vuln-{vid}",
            "kind": "finding",
            "label": f"{f['priority']} · {f['status']}",
            "urgent": f["priority"] == "URGENT" and f["status"] != "RESOLVED",
        })

    asset_stats = []
    for a in data["asset"]:
        aid = a["asset_id"]
        sw_count = sum(1 for i in data["asset_software"] if i["asset_id"] == aid)
        open_count = sum(1 for f in findings if f["asset_id"] == aid and f["status"] != "RESOLVED")
        asset_stats.append({"name": a["asset_name"], "software": sw_count, "findings": open_count})

    telemetry = {
        "severity": sev_counts,
        "cvss_buckets": cvss_buckets,
        "status_priority": status_priority,
        "graph": {"nodes": nodes, "links": links},
        "asset_stats": asset_stats,
    }

    return {
        "data": data,
        "lookup": lookup,
        "mode": MODE,
        "statuses": STATUSES,
        "unresolved": unresolved,
        "resolved": resolved,
        "urgent": urgent,
        "resolution_rate": resolution_rate,
        "telemetry": telemetry,
        "telemetry_json": json.dumps(telemetry),
    }


@app.get("/")
def dashboard():
    ctx = load_context()
    return render_template("index.html", active_page="overview", **ctx)


@app.get("/vulnerabilities")
def vulnerabilities_page():
    ctx = load_context()
    return render_template("vulnerabilities.html", active_page="vulnerabilities", **ctx)


@app.get("/findings")
def findings_page():
    ctx = load_context()
    return render_template("findings.html", active_page="findings", **ctx)


@app.get("/inventory")
def inventory_page():
    ctx = load_context()
    return render_template("inventory.html", active_page="inventory", **ctx)


@app.get("/remediation")
def remediation_page():
    ctx = load_context()
    return render_template("remediation.html", active_page="remediation", **ctx)


@app.get("/architecture")
def architecture_page():
    ctx = load_context()
    with closing(connect()) as db:
        report_unresolved = rows(
            db,
            """SELECT a.asset_name, v.reference_code, v.title, v.severity, f.status
               FROM finding f
               JOIN asset a ON a.asset_id = f.asset_id
               JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
               WHERE f.status IN ('OPEN','IN_PROGRESS')
               ORDER BY a.asset_name, v.reference_code""",
        )
        report_inventory = rows(
            db,
            """SELECT a.asset_name, s.vendor, s.product_name, i.installed_version
               FROM asset_software i
               JOIN asset a ON a.asset_id = i.asset_id
               JOIN software s ON s.software_id = i.software_id
               ORDER BY a.asset_name, s.product_name""",
        )
        report_remediation = rows(
            db,
            """SELECT f.finding_id, a.asset_name, v.reference_code, r.action_date, r.action_note
               FROM remediation r
               JOIN finding f ON f.finding_id = r.finding_id
               JOIN asset a ON a.asset_id = f.asset_id
               JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
               ORDER BY f.finding_id, r.action_date, r.remediation_id""",
        )
    return render_template(
        "architecture.html",
        active_page="architecture",
        report_unresolved=report_unresolved,
        report_inventory=report_inventory,
        report_remediation=report_remediation,
        **ctx,
    )


@app.get("/docs/<path:filename>")
def docs_file(filename):
    allowed = {
        "CVMS-6-Table-Chen-ERD.svg",
        "CVMS-6-Table-Chen-ERD.pdf",
        "CVMS-6-Table-Chen-ERD.png",
        "CVMS-Relational-Schema.pdf",
        "CVMS-Relational-Schema.png",
    }
    if filename not in allowed:
        abort(404)
    return send_from_directory(ROOT / "docs", filename)


@app.post("/add/<table>")
def add_record(table):
    try:
        if table == "asset":
            record = {"asset_name": value("asset_name", 100), "asset_type": value("asset_type", 40)}
        elif table == "software":
            record = {"vendor": value("vendor", 80), "product_name": value("product_name", 100)}
        elif table == "asset_software":
            record = {
                "asset_id": id_value("asset_id"),
                "software_id": id_value("software_id"),
                "installed_version": value("installed_version", 40),
            }
        elif table == "vulnerability":
            cvss = score_value("cvss_score")
            record = {
                "reference_code": value("reference_code", 30).upper(),
                "title": value("title", 200),
                "cvss_score": cvss,
                "severity": severity(cvss),
            }
        elif table == "finding":
            record = {
                "asset_id": id_value("asset_id"),
                "vulnerability_id": id_value("vulnerability_id"),
            }
        elif table == "remediation":
            record = {
                "finding_id": id_value("finding_id"),
                "action_note": value("action_note", 300),
            }
        else:
            raise ValueError("Unknown record type.")
        with closing(connect()) as db:
            add(db, table, record)
            db.commit()
        flash("Record added.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except Exception:
        app.logger.exception("Record rejected")
        flash("Record not added. Check duplicates, selected records, or database connectivity.", "error")
    return safe_redirect("dashboard", "#" + table)


@app.post("/status")
def change_status():
    try:
        status = request.form.get("status", "")
        if status not in STATUSES:
            raise ValueError("Select a valid status.")
        with closing(connect()) as db:
            count = execute(
                db,
                "UPDATE finding SET status=:status WHERE finding_id=:finding_id",
                {"status": status, "finding_id": id_value("finding_id")},
            )
            if count != 1:
                raise ValueError("Finding not found.")
            db.commit()
        flash("Finding status updated.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except Exception:
        app.logger.exception("Status update failed")
        flash("Status update failed.", "error")
    return safe_redirect("dashboard", "#finding")


@app.post("/import")
def import_feed():
    try:
        records = fetch_cves(request.form.get("cve_id", ""))
        with closing(connect()) as db:
            inserted, updated, unchanged = import_cves(db, records)
            db.commit()
        flash(
            f"NVD: {inserted} inserted, {updated} updated, {unchanged} unchanged. "
            "Unscored records are skipped; no asset findings are created.",
            "ok",
        )
    except ValueError as exc:
        flash(str(exc), "error")
    except Exception:
        app.logger.exception("NVD import failed")
        flash("NVD import failed. Check internet access or try again later. Existing data is unchanged.", "error")
    return safe_redirect("dashboard", "#vulnerability")


@app.post("/update/<table>")
def update_record(table):
    defaults = {
        "asset": "inventory_page",
        "software": "inventory_page",
        "asset_software": "inventory_page",
        "vulnerability": "vulnerabilities_page",
        "remediation": "remediation_page",
    }
    try:
        if table == "asset":
            params = {
                "asset_id": id_value("asset_id"),
                "asset_name": value("asset_name", 100),
                "asset_type": value("asset_type", 40),
            }
            sql = "UPDATE asset SET asset_name=:asset_name, asset_type=:asset_type WHERE asset_id=:asset_id"
        elif table == "software":
            params = {
                "software_id": id_value("software_id"),
                "vendor": value("vendor", 80),
                "product_name": value("product_name", 100),
            }
            sql = "UPDATE software SET vendor=:vendor, product_name=:product_name WHERE software_id=:software_id"
        elif table == "asset_software":
            params = {
                "installation_id": id_value("installation_id"),
                "installed_version": value("installed_version", 40),
            }
            sql = "UPDATE asset_software SET installed_version=:installed_version WHERE installation_id=:installation_id"
        elif table == "vulnerability":
            params = {
                "vulnerability_id": id_value("vulnerability_id"),
                "title": value("title", 200),
                "cvss_score": score_value("cvss_score"),
            }
            sql = "UPDATE vulnerability SET title=:title, cvss_score=:cvss_score WHERE vulnerability_id=:vulnerability_id"
        elif table == "remediation":
            params = {
                "remediation_id": id_value("remediation_id"),
                "action_note": value("action_note", 300),
            }
            sql = "UPDATE remediation SET action_note=:action_note WHERE remediation_id=:remediation_id"
        else:
            raise ValueError("Unknown record type.")
        with closing(connect()) as db:
            count = execute(db, sql, params)
            if count != 1:
                raise ValueError("Record not found.")
            db.commit()
        flash("Record updated.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except Exception:
        app.logger.exception("Update failed")
        flash("Record not updated. Check duplicates or database connectivity.", "error")
    return safe_redirect(defaults.get(table, "dashboard"))


@app.post("/delete/<table>")
def delete_record(table):
    defaults = {
        "asset": "inventory_page",
        "software": "inventory_page",
        "asset_software": "inventory_page",
        "vulnerability": "vulnerabilities_page",
        "finding": "findings_page",
        "remediation": "remediation_page",
    }
    try:
        with closing(connect()) as db:
            if table == "asset":
                removed = remove_asset(db, id_value("asset_id"))
                msg = (
                    f"Asset removed ({removed['installations']} installations, "
                    f"{removed['findings']} findings, {removed['remediations']} remediation notes cleared)."
                )
            elif table == "software":
                removed = remove_software(db, id_value("software_id"))
                msg = f"Software removed ({removed['installations']} installations cleared)."
            elif table == "asset_software":
                remove_installation(db, id_value("installation_id"))
                msg = "Installation removed."
            elif table == "vulnerability":
                removed = remove_vulnerability(db, id_value("vulnerability_id"))
                msg = (
                    f"Vulnerability removed ({removed['findings']} findings, "
                    f"{removed['remediations']} remediation notes cleared)."
                )
            elif table == "finding":
                removed = remove_finding(db, id_value("finding_id"))
                msg = f"Finding removed ({removed['remediations']} remediation notes cleared)."
            elif table == "remediation":
                remove_remediation(db, id_value("remediation_id"))
                msg = "Remediation note removed."
            else:
                raise ValueError("Unknown record type.")
            db.commit()
        flash(msg, "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    except Exception:
        app.logger.exception("Record removal failed")
        flash("Record could not be removed.", "error")
    return safe_redirect(defaults.get(table, "dashboard"))


if __name__ == "__main__":
    initialize()
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False, threaded=False)
