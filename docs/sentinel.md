# Malify → Microsoft Sentinel

Malify writes one JSON object per finding when you pass `--jsonl` (and always for `watch`,
to `<data dir>/reports/watch.jsonl`). Each line has a `TimeGenerated` field, so it maps
straight onto a Log Analytics custom table.

```powershell
malify scan --jsonl C:\ProgramData\Malify\malify.jsonl
malify vuln --jsonl C:\ProgramData\Malify\malify.jsonl
```

## Option A: Azure Monitor Agent (recommended for endpoints)

1. Create a custom table `Malify_CL` (Log Analytics workspace → Tables → Create → *New custom log (DCR-based)*)
   using a sample line from the JSONL file.
2. Create a Data Collection Rule with a **Custom JSON Logs** data source pointing at
   `C:\ProgramData\Malify\*.jsonl`, with destination `Custom-Malify_CL`.
3. Associate the DCR with the machines that run Malify (Arc-enabled or Azure VMs).
4. Schedule `malify scan` / `malify vuln` with Task Scheduler (e.g. daily, run whether user is logged on or not).

## Option B: Logs Ingestion API (scripts / CI)

Create a DCR + DCE for `Malify_CL`, give an app registration the *Monitoring Metrics
Publisher* role on the DCR, then post the JSONL with `azure-monitor-ingestion`
(`LogsIngestionClient.upload(rule_id, "Custom-Malify_CL", logs)`).

## Table schema

| Column | Type | Notes |
|---|---|---|
| TimeGenerated | datetime | scan time (UTC) |
| id | string | finding GUID |
| category | string | `malware` / `heuristic` / `persistence` / `vulnerability` |
| severity | string | `informational` … `critical` |
| title | string | human-readable summary |
| target | string | file path, autostart location, or `software version` |
| detection | string | rule name / hash family / top CVE |
| sha256 | string | for file findings |
| host | string | computer name |
| os | string | |
| details | dynamic | engine hits, command line, CVE list, KEV entries, quarantine id… |

## KQL

**New malware detections in the last 24h**
```kql
Malify_CL
| where TimeGenerated > ago(24h)
| where category in ("malware", "heuristic") and severity in ("high", "critical")
| extend Hits = parse_json(details).hits, Action = tostring(parse_json(details).action)
| project TimeGenerated, host, severity, detection, target, sha256, Action
| order by TimeGenerated desc
```

**Same hash seen on multiple hosts (possible spread)**
```kql
Malify_CL
| where TimeGenerated > ago(7d) and isnotempty(sha256) and category == "malware"
| summarize Hosts = dcount(host), HostList = make_set(host, 20), FirstSeen = min(TimeGenerated)
    by sha256, detection
| where Hosts > 1
| order by Hosts desc
```

**Enrich with Defender: did the file execute?**
```kql
let malify = Malify_CL
    | where TimeGenerated > ago(7d) and category == "malware" and isnotempty(sha256)
    | distinct sha256, detection;
DeviceProcessEvents
| where Timestamp > ago(7d)
| join kind=inner malify on $left.SHA256 == $right.sha256
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, detection
```

**Suspicious persistence**
```kql
Malify_CL
| where category == "persistence" and severity in ("medium", "high", "critical")
| extend d = parse_json(details)
| project TimeGenerated, host, severity, target, Command = tostring(d.command),
          Reasons = d.reasons, FileDetections = d.file_detections
| order by TimeGenerated desc
```

**Actively exploited (KEV) vulnerabilities across the estate, as the patch-first list**
```kql
Malify_CL
| where category == "vulnerability"
| summarize arg_max(TimeGenerated, *) by host, target
| extend d = parse_json(details)
| mv-expand kev = d.kev
| where isnotempty(kev)
| project host, Software = tostring(d.software), Version = tostring(d.version),
          CVE = tostring(kev.cve), Name = tostring(kev.name), Ransomware = tostring(kev.ransomware),
          FixedIn = tostring(d.fixed_in)
| order by Ransomware desc, host asc
```

**Vulnerability posture per host**
```kql
Malify_CL
| where category == "vulnerability"
| summarize arg_max(TimeGenerated, *) by host, target
| summarize Critical = countif(severity == "critical"), High = countif(severity == "high"),
            Medium = countif(severity == "medium"), Apps = count() by host
| order by Critical desc, High desc
```

## Analytics rule idea

Schedule the first query every 15 minutes as an analytics rule. Map `host` → Host entity
and `sha256` → FileHash entity (algorithm SHA256) and set the severity from the `severity`
column. You then get Malify detections as Sentinel incidents next to your Defender alerts.
