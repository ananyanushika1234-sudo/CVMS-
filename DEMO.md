# CVMS classroom demonstration

## Opening explanation

“Suppose the same outdated program is installed on a web server and a lab computer.
The team fixes the lab computer first. How do we show that the server still needs work?
Our Cyber Vulnerability Management System stores the problem once and tracks progress
separately for each affected device. We can also see what action was taken and when.”

Open [Overview](http://127.0.0.1:5000/). Point to **Oracle Database** in the sidebar.
The original sample has two devices, three software installations, three catalogue
entries and three findings. Two findings still need work. Both refer to `DEMO-001`.
The Web Server finding is open and the Lab PC finding is in progress.

## Five-minute walkthrough

1. **Assets & software.** Show the two devices. Demo Web Service version 1.0 appears on
   both. We store its vendor and product name once. Each installation stores a device,
   a software product and the version on that device.
2. **CVE catalogue.** Use the manual form to add `LAB-101`, title
   `Missing web service update`, score `9.4`. Click **Add entry**. Show the
   **CRITICAL** label. This is a fictional class example. If the reference already
   exists, use a fresh one throughout. The number of findings has not changed yet.
3. **Asset findings.** Select **Web Server** and the new reference. Click
   **Record finding**. Point to **OPEN** and **URGENT**. Explain that a catalogue
   entry describes a problem. A finding means someone verified it on a specific device.
   CVMS does not scan devices. Recording the same pair twice is blocked by a unique constraint.
4. **CVE catalogue.** Edit the new score to `5.0` and click **Save**. Explain that
   you are simulating a corrected assessment. The severity becomes **MEDIUM**.
   Return to **Asset findings**. Its priority is now **NORMAL** and its status is still **OPEN**.
5. **Remediation log.** Select that finding, enter `Scheduled the update for the lab session`
   and click **Log action**. Return to **Asset findings**. The status has moved to
   **IN_PROGRESS**. A scheduled action does not prove that the problem is fixed.
6. **Schema & reports.** Show the new issue in the unresolved report and the note in
   the action history. Open the **Relational schema (SVG)** and explain the keys below.
7. **Asset findings.** Assume the update has now been verified. Choose **RESOLVED**
   and click **Save**. Return to the reports. The issue disappears from the unresolved
   list while its history remains. This is why we normally resolve records instead of deleting them.
8. **Optional DELETE demonstration.** Add a spare asset called `Practice Laptop`,
   type `WORKSTATION`. Remove only this unused asset. Removing a linked asset also
   removes its installations, findings and notes. Leave the two original devices intact.

The manual demonstration works without internet access once Oracle and Flask are running.
For an optional online example, enter a public CVE ID in **Fetch and import**.
Python reads the National Vulnerability Database response, keeps scored records and
updates an existing reference when it changes. An import never assigns a problem to a device.

## How the six tables fit together

| Table | What one row represents |
|---|---|
| ASSET | One device, such as the Web Server |
| SOFTWARE | One product from one vendor |
| ASSET_SOFTWARE | One product installed on a particular device, including its version |
| VULNERABILITY | One known problem and its severity score |
| FINDING | One affected device and problem pair, with status and priority |
| REMEDIATION | One dated action for one finding |

A **primary key** identifies a row. A **foreign key** points to an existing row in another table.
For example, FINDING has its own ID and two foreign keys, asset_id and vulnerability_id.
REMEDIATION uses finding_id so a finding can have several action notes.
The two linking tables let many devices share products and vulnerabilities without copying descriptions.

## What happens after a click

The browser uses HTML forms, CSS and plain JavaScript. Flask receives the request,
checks the input and sends SQL with separate values to Oracle. Oracle checks constraints
and runs triggers. Flask commits a successful change, then reloads the data for the page.
The graph uses SVG and the charts use Canvas. Flask runs on the server.

| Action | SQL operation |
|---|---|
| Add an entry | INSERT |
| Display a report | SELECT with JOIN |
| Save a new score or status | UPDATE |
| Remove the spare asset | DELETE |

### Explain this report aloud

```sql
SELECT a.asset_name, v.reference_code, v.severity, f.status
FROM finding f
JOIN asset a ON a.asset_id = f.asset_id
JOIN vulnerability v ON v.vulnerability_id = f.vulnerability_id
WHERE f.status IN ('OPEN', 'IN_PROGRESS')
ORDER BY a.asset_name, v.reference_code;
```

“I start with the findings. The first join gives me the device name. The second gives
me the problem code and severity. The WHERE clause keeps issues still needing work.
ORDER BY groups them visually by device.” The full queries are in [reports.sql](sql/reports.sql).

### Four automatic database rules

A trigger is code Oracle runs automatically when a specified database change occurs.
Open [triggers.sql](sql/triggers.sql) to show each rule.

| Trigger | What it does |
|---|---|
| trg_cvss_severity | Converts the 0–10 score into a severity label |
| trg_finding_priority | Sets urgent priority for a new finding with a score of at least 9 and maintains the update time |
| trg_refresh_priority | Recalculates the priority of every linked finding after a score change |
| trg_remediation_progress | Changes an open finding to in progress after an action is logged |

**CVE** means Common Vulnerabilities and Exposures. A CVE ID identifies a published problem.
**CVSS** means Common Vulnerability Scoring System. In this project, 0 means none,
0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high and 9.0–10 critical.
Severity describes the problem, priority tells us which findings to handle first,
and status tells us how far the work has progressed.

## Closing statement

“The same vulnerability can affect several devices, and each device can be fixed at a
different time. Oracle keeps those records connected, applies the same priority rules
to every finding and lets us report what still needs work.”
