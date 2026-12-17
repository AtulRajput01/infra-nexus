#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║       AWS Inspector EC2 Instance CVE Report Generator             ║
║                                                                  ║
║  Fetches findings from AWS Inspector for specified EC2 instances  ║
║  across one or more regions, then generates a                     ║
║  self-contained HTML report.                                      ║
║                                                                  ║
║  Usage:                                                          ║
║    python3 inspector_instance_cve_report.py --instance-ids       ║
║      i-123 i-456 [--date YYYY-MM-DD]                              ║
╚══════════════════════════════════════════════════════════════════╝
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

# ──────────────────────────────────────────────────────────────────────────────
#  CONSTANTS / DEFAULTS
# ──────────────────────────────────────────────────────────────────────────────
# Edit these values to run the script without command-line options.
INSTANCE_IDS = ["i-hhskjhsiehwo", "hwekjwhnklew", "ib9954", "i-037", "i-885"]  # Example: ["i-0123456789abcdef0", "i-abcdef0123456789"]
REPORT_DATE = None  # Set "YYYY-MM-DD" for historical status; None includes current ACTIVE findings

DEFAULT_REGIONS = ["us-east-1"]
DEFAULT_OUTPUT  = "instance_cve_report.html"
PAGE_SIZE       = 100
RESOURCE_ID_FILTER_LIMIT = 10

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
                  "INFORMATIONAL": 4, "UNTRIAGED": 5}
SEVERITY_COLOR = {
    "CRITICAL":     "#ff4444",
    "HIGH":         "#ff8c00",
    "MEDIUM":       "#f5c518",
    "LOW":          "#4caf50",
    "INFORMATIONAL":"#2196f3",
    "UNTRIAGED":    "#9e9e9e",
}
TAG_PILL_STYLE = {
    "prod":    ("background:#1a3a5c;border-color:#2563eb66;color:#60a5fa"),
    "prod-v2": ("background:#2a1a5c;border-color:#7c3aed66;color:#a78bfa"),
    "prodv2":  ("background:#1a3050;border-color:#0891b266;color:#38bdf8"),
}

# ──────────────────────────────────────────────────────────────────────────────
#  CLI
# ──────────────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="Generate an AWS Inspector CVE HTML report for EC2 instances.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--instance-ids", nargs="+", default=INSTANCE_IDS, metavar="INSTANCE_ID",
        help="One or more EC2 instance IDs (default: INSTANCE_IDS at the top of this script)",
    )
    p.add_argument(
        "--regions", nargs="+", default=DEFAULT_REGIONS, metavar="REGION",
        help=f"AWS regions to scan (default: {DEFAULT_REGIONS})",
    )
    p.add_argument(
        "--profile", default=None, metavar="PROFILE",
        help="AWS CLI profile name (default: use environment / default profile)",
    )
    p.add_argument(
        "--output", default=DEFAULT_OUTPUT, metavar="FILE",
        help=f"Output HTML file path (default: {DEFAULT_OUTPUT})",
    )
    p.add_argument(
        "--cache-dir", default=None, metavar="DIR",
        help="Directory to cache fetched pages (skip re-fetching on re-runs)",
    )
    p.add_argument(
        "--no-cache", action="store_true",
        help="Ignore cached pages and re-fetch everything",
    )
    p.add_argument(
        "--severity", nargs="+",
        choices=["CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL","UNTRIAGED"],
        default=None,
        help="Only include these severities in the report",
    )
    p.add_argument(
        "--title", default=None, metavar="TITLE",
        help="Custom report title (default: auto-generated from account ID)",
    )
    p.add_argument(
        "--min-score", type=float, default=None, metavar="SCORE",
        help="Only include findings with Inspector score >= SCORE (e.g. 7.0)",
    )
    p.add_argument(
        "--date", type=parse_date,
        default=parse_date(REPORT_DATE) if REPORT_DATE else None,
        metavar="YYYY-MM-DD",
        help="Show findings/status as of this UTC date using Security Hub history; omit for current",
    )
    args = p.parse_args()
    if not args.instance_ids:
        p.error("provide --instance-ids or set INSTANCE_IDS at the top of this script")
    if args.date and args.date > datetime.now(timezone.utc).date():
        p.error("--date cannot be in the future")
    args.instance_ids = list(dict.fromkeys(args.instance_ids))
    return args


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as exc:
        raise argparse.ArgumentTypeError("date must use YYYY-MM-DD format") from exc


# ──────────────────────────────────────────────────────────────────────────────
#  AWS HELPERS
# ──────────────────────────────────────────────────────────────────────────────
def aws_cmd(args, profile=None, retries=4):
    """Run an AWS CLI command and return parsed JSON, with exponential-backoff retry on throttling."""
    cmd = ["aws"] + args + ["--output", "json"]
    if profile:
        cmd = ["aws", "--profile", profile] + args + ["--output", "json"]
    for attempt in range(retries):
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            return json.loads(result.stdout)
        err = result.stderr.strip()
        if any(k in err for k in (
            "ThrottlingException", "Rate exceeded", "RequestLimitExceeded",
            "LimitExceededException", "TooManyRequestsException",
        )):
            wait = 2 ** attempt
            print(f"    [throttled] retrying in {wait}s (attempt {attempt+1}/{retries})…", flush=True)
            time.sleep(wait)
            continue
        raise RuntimeError(f"AWS CLI error: {err}")
    raise RuntimeError(f"AWS CLI failed after {retries} retries (throttled)")


def get_account_id(profile=None):
    try:
        data = aws_cmd(["sts", "get-caller-identity"], profile)
        return data.get("Account", "unknown")
    except Exception:
        return "unknown"


def fetch_findings_batch(region, instance_ids, date_filter, profile, cache_dir, no_cache):
    """
    Fetch findings for up to 10 EC2 instance IDs in a region.
    Pages through all results and returns a flat list of finding dicts.
    Optionally caches pages to disk for faster re-runs.
    """
    print(f"  [{region}] Fetching findings for {len(instance_ids)} instance(s)...", flush=True)

    if cache_dir:
        cache_input = "inspector-active-status-v2:" + json.dumps({
            "instance_ids": sorted(set(instance_ids)),
            "as_of_date": date_filter.isoformat() if date_filter else None,
        })
        cache_key = hashlib.sha256(cache_input.encode("utf-8")).hexdigest()[:12]
        region_cache = os.path.join(cache_dir, "ec2", region, cache_key)
        os.makedirs(region_cache, exist_ok=True)
    else:
        region_cache = None

    filter_criteria = {
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}],
        "resourceId": [
            {"comparison": "EQUALS", "value": instance_id}
            for instance_id in instance_ids
        ],
    }
    if date_filter:
        filter_criteria["firstObservedAt"] = [{
            "endInclusive": _date_end_utc(date_filter).timestamp(),
        }]
    else:
        filter_criteria["findingStatus"] = [{
            "comparison": "EQUALS",
            "value": "ACTIVE",
        }]
    instance_filter = json.dumps(filter_criteria)

    findings = []
    next_token = ""
    page = 0

    while True:
        page += 1
        page_file = os.path.join(region_cache, f"page_{page:04d}.json") if region_cache else None

        # Use cache if available and not bypassed
        if page_file and os.path.exists(page_file) and not no_cache:
            with open(page_file) as f:
                data = json.load(f)
            print(f"    Page {page:03d}: {len(data.get('findings',[]))} (cached)", flush=True)
        else:
            cmd_args = [
                "inspector2", "list-findings",
                "--region", region,
                "--filter-criteria", instance_filter,
                "--max-results", str(PAGE_SIZE),
            ]
            if next_token:
                cmd_args += ["--next-token", next_token]

            try:
                data = aws_cmd(cmd_args, profile)
            except Exception as e:
                print(f"    ERROR on page {page}: {e}", flush=True)
                raise RuntimeError(f"Failed to fetch Inspector page {page} in {region}") from e

            if page_file:
                with open(page_file, "w") as f:
                    json.dump(data, f)

            batch = data.get("findings", [])
            print(f"    Page {page:03d}: {len(batch):3d}  (running total: {len(findings) + len(batch)})", flush=True)

        batch = data.get("findings", [])
        findings.extend(batch)
        next_token = data.get("nextToken", "")

        if not next_token or not batch:
            break

    print(f"  [{region}] Done — {len(findings)} total findings", flush=True)
    return findings


def fetch_all_findings(
    region, instance_ids, profile=None, cache_dir=None, no_cache=False, date_filter=None,
):
    findings = []
    for start in range(0, len(instance_ids), RESOURCE_ID_FILTER_LIMIT):
        id_batch = instance_ids[start:start + RESOURCE_ID_FILTER_LIMIT]
        findings.extend(
            fetch_findings_batch(
                region, id_batch, date_filter, profile, cache_dir, no_cache
            )
        )
    return findings


# ──────────────────────────────────────────────────────────────────────────────
#  DATA PROCESSING
# ──────────────────────────────────────────────────────────────────────────────
def _days_ago(date_str):
    """Return 'X days ago' string from a date string like '2024-01-15 10:00:00'."""
    if not date_str or date_str == "None":
        return ""
    try:
        dt = datetime.strptime(date_str[:19], "%Y-%m-%d %H:%M:%S")
        delta = datetime.now() - dt
        days = delta.days
        if days == 0:
            return "today"
        if days == 1:
            return "1 day ago"
        return f"{days} days ago"
    except Exception:
        return ""


def _timestamp_utc(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _date_end_utc(date_filter):
    next_day = datetime(
        date_filter.year, date_filter.month, date_filter.day, tzinfo=timezone.utc
    ) + timedelta(days=1)
    return next_day - timedelta(milliseconds=1)


def _securityhub_identifier(finding):
    parts = finding.get("findingArn", "").split(":", 5)
    if len(parts) != 6 or parts[2] != "inspector2":
        return None, None
    partition, region = parts[1], parts[3]
    return region, {
        "Id": finding["findingArn"],
        "ProductArn": f"arn:{partition}:securityhub:{region}::product/aws/inspector",
    }


def fetch_finding_history(finding, date_filter, profile=None):
    region, identifier = _securityhub_identifier(finding)
    if not identifier:
        raise RuntimeError(f"Cannot determine Security Hub identifier for {finding.get('findingArn')}")

    start_time = (_date_end_utc(date_filter) + timedelta(milliseconds=1)).isoformat()
    end_time = datetime.now(timezone.utc).isoformat()
    records = []
    next_token = ""
    while True:
        command = [
            "securityhub", "get-finding-history",
            "--region", region,
            "--finding-identifier", json.dumps(identifier),
            "--start-time", start_time,
            "--end-time", end_time,
            "--max-results", "100",
        ]
        if next_token:
            command += ["--next-token", next_token]
        response = aws_cmd(command, profile)
        records.extend(response.get("Records", []))
        next_token = response.get("NextToken", "")
        if not next_token:
            break

    changes = []
    status_field_changed = False
    finding_created_after_date = False
    for record in records:
        updated_at = _timestamp_utc(record.get("UpdateTime"))
        if not updated_at or updated_at <= _date_end_utc(date_filter):
            continue
        if record.get("FindingCreated"):
            finding_created_after_date = True
        for update in record.get("Updates", []):
            field = update.get("UpdatedField", "").lower()
            if field == "productfields.aws/inspector/findingstatus":
                status_field_changed = True
                old_value = update.get("OldValue")
                if old_value is not None:
                    try:
                        old_value = json.loads(old_value)
                    except (TypeError, json.JSONDecodeError):
                        pass
                changes.append((updated_at, old_value))

    if finding_created_after_date:
        return "HISTORY UNAVAILABLE"
    if changes:
        old_value = min(changes, key=lambda change: change[0])[1]
        return str(old_value) if old_value is not None else "HISTORY UNAVAILABLE"
    if status_field_changed:
        return "HISTORY UNAVAILABLE"
    return finding.get("status", "UNKNOWN")


def resolve_historical_statuses(findings, date_filter, profile=None):
    cutoff = _date_end_utc(date_filter)
    needs_history = {}
    statuses = {}
    for finding in findings:
        arn = finding.get("findingArn", "")
        updated_at = _timestamp_utc(finding.get("updatedAt"))
        if arn and not updated_at:
            statuses[arn] = "HISTORY UNAVAILABLE"
        elif arn and updated_at and updated_at > cutoff:
            needs_history[arn] = finding

    if not needs_history:
        return statuses

    print(
        f"  Checking Security Hub history for {len(needs_history)} findings changed after "
        f"{date_filter.isoformat()}...",
        flush=True,
    )
    workers = min(len(needs_history), 8)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(fetch_finding_history, finding, date_filter, profile): arn
            for arn, finding in needs_history.items()
        }
        for future in as_completed(futures):
            arn = futures[future]
            try:
                statuses[arn] = future.result()
            except RuntimeError as exc:
                print(f"  WARNING: Could not retrieve Security Hub history for {arn}: {exc}")
                statuses[arn] = "HISTORY UNAVAILABLE"
    return statuses


def process_findings(
    all_raw, instance_ids, severity_filter=None, min_score=None,
    date_filter=None, historical_statuses=None,
):
    """
    Deduplicate by findingArn, then retain findings for the requested EC2 instance.
    Returns:
      - repo_tag_rows  : dict[repo][tag] = [row, ...]
      - severity_counts: dict[severity] = int
      - tag_counts     : dict[tag] = int
      - all_cve_ids    : set of CVE IDs
    """
    # Deduplicate
    requested_instances = set(instance_ids)
    unique_by_arn, unique = {}, []
    for f in all_raw:
        arn = f.get("findingArn", "")
        if not arn:
            unique.append(f)
            continue
        if arn not in unique_by_arn:
            merged = dict(f)
            merged["resources"] = list(f.get("resources", []))
            unique_by_arn[arn] = merged
            unique.append(merged)
            continue

        merged = unique_by_arn[arn]
        resource_keys = {
            (resource.get("region", ""), resource.get("id") or json.dumps(resource, sort_keys=True))
            for resource in merged.get("resources", [])
        }
        for resource in f.get("resources", []):
            resource_key = (
                resource.get("region", ""),
                resource.get("id") or json.dumps(resource, sort_keys=True),
            )
            if resource_key not in resource_keys:
                merged["resources"].append(resource)
                resource_keys.add(resource_key)

    print(f"\n  Raw findings  : {len(all_raw)}")
    print(f"  After dedup   : {len(unique)}")

    repo_tag_rows   = defaultdict(lambda: defaultdict(list))
    severity_counts = defaultdict(int)
    tag_counts      = defaultdict(int)
    all_cve_ids     = set()
    for instance_id in instance_ids:
        repo_tag_rows[instance_id]
        tag_counts[instance_id] = 0

    for finding in unique:
        if not date_filter and finding.get("status") != "ACTIVE":
            continue

        updated_at = _timestamp_utc(finding.get("updatedAt"))
        first_observed_at = _timestamp_utc(finding.get("firstObservedAt"))
        if date_filter and (
            first_observed_at is None
            or first_observed_at > _date_end_utc(date_filter)
        ):
            continue

        sev   = finding.get("severity", "UNTRIAGED")
        score = finding.get("inspectorScore")

        if severity_filter and sev not in severity_filter:
            continue
        if min_score is not None and (score is None or float(score) < min_score):
            continue

        for res in finding.get("resources", []):
            det = res.get("details", {}).get("awsEc2Instance", {})
            resource_instance_id = det.get("instanceId") or res.get("id", "")
            region = res.get("region", "")

            if resource_instance_id not in requested_instances:
                continue

            pvd       = finding.get("packageVulnerabilityDetails", {})
            cve_id    = pvd.get("vulnerabilityId") or finding.get("title", "N/A")
            cvss_list = pvd.get("cvss", [])
            vuln_pkgs = pvd.get("vulnerablePackages", [])
            first_str = str(finding.get("firstObservedAt", ""))[:19].replace("T", " ")

            all_cve_ids.add(cve_id)
            severity_counts[sev] += 1

            row = {
                "cve_id":      cve_id,
                "severity":    sev,
                "score":       score,
                "cvss_vector": cvss_list[0].get("scoringVector", "") if cvss_list else "",
                "title":       finding.get("title", ""),
                "description": finding.get("description", ""),
                "status": (
                    (historical_statuses or {}).get(
                        finding.get("findingArn"), finding.get("status", "UNKNOWN")
                    )
                    if date_filter else finding.get("status", "")
                ),
                "updated_at":  updated_at.strftime("%Y-%m-%d %H:%M:%S") if updated_at else "",
                "first_seen":  first_str,
                "first_seen_ago": _days_ago(first_str),
                "last_seen":   str(finding.get("lastObservedAt",  ""))[:19].replace("T", " "),
                "packages":    vuln_pkgs,
                "remediation": finding.get("remediation", {}).get("recommendation", {}).get("text", ""),
                "fix_url":     pvd.get("sourceUrl", ""),
                "image_hash":  det.get("imageId", ""),
                "platform":    det.get("platform", ""),
                "pushed_at":   "",
                "region":      region,
                "repo":        resource_instance_id,
                "tag":         resource_instance_id,
                "all_tags":    [resource_instance_id],
            }

            tag_counts[resource_instance_id] += 1
            repo_tag_rows[resource_instance_id][resource_instance_id].append(row)

    return repo_tag_rows, severity_counts, tag_counts, all_cve_ids


# ──────────────────────────────────────────────────────────────────────────────
#  HTML RENDERING
# ──────────────────────────────────────────────────────────────────────────────
def esc(s):
    return str(s or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")

def sev_badge(sev):
    return f'<span class="badge sev-{sev.lower()}">{sev}</span>'

def score_cell(score, sev):
    if score is None:
        return '<span class="score-na">—</span>'
    col = SEVERITY_COLOR.get(sev, "#9e9e9e")
    return f'<span class="score" style="color:{col}">{float(score):.1f}</span>'

def pkg_html(pkgs):
    if not pkgs:
        return '<span class="muted">—</span>'
    out = []
    for p in pkgs:
        fix = (f' <span class="fix-ver">→ fix: {esc(p.get("fixedInVersion",""))}</span>'
               if p.get("fixedInVersion") else "")
        fp  = (f'<div class="pkg-path">{esc(p.get("filePath",""))}</div>'
               if p.get("filePath") else "")
        out.append(
            f'<div class="pkg-item">'
            f'<span class="pkg-name">{esc(p.get("name",""))}</span> '
            f'<span class="pkg-ver">{esc(p.get("version",""))}</span>'
            f'{fix}{fp}</div>'
        )
    return "".join(out)

def tag_pill_html(tag):
    style = TAG_PILL_STYLE.get(tag, "background:#1a2a3a;border-color:#33445566;color:#94a3b8")
    return f'<span class="tag-pill" style="{style}">{esc(tag)}</span>'

def render_sev_bar(severity_counts, total_findings):
    parts = []
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL"]:
        cnt = severity_counts.get(sev, 0)
        if not cnt: continue
        pct = cnt / (total_findings or 1) * 100
        col = SEVERITY_COLOR[sev]
        parts.append(
            f'<div class="sev-seg" style="width:{pct:.2f}%;background:{col}" '
            f'title="{sev}: {cnt} ({pct:.1f}%)"></div>'
        )
    return '<div class="sev-bar">' + "".join(parts) + "</div>"

def render_sev_legend(severity_counts):
    items = []
    for sev, col in SEVERITY_COLOR.items():
        cnt = severity_counts.get(sev, 0)
        if cnt:
            items.append(
                f'<div class="leg-item">'
                f'<span class="leg-dot" style="background:{col}"></span>'
                f'{sev}: <strong>{cnt}</strong></div>'
            )
    return "".join(items)

def render_stat_card(label, value, color):
    return (f'<div class="sc">'
            f'<div class="sc-val" style="color:{color}">{value}</div>'
            f'<div class="sc-lbl">{label}</div></div>')

def render_finding_rows(rows_list):
    rows_sorted = sorted(rows_list, key=lambda x: (
        SEVERITY_ORDER.get(x["severity"], 9), -(x["score"] or 0)
    ))
    out = []
    for i, r in enumerate(rows_sorted, 1):
        sev      = r["severity"]
        score_v  = f'{float(r["score"]):.1f}' if r["score"] is not None else ""
        fix_url  = r.get("fix_url", "")
        ago_txt  = r.get("first_seen_ago") or r["first_seen"]
        ago_tip  = f' title="{esc(r["first_seen"])}"' if r.get("first_seen_ago") else ""
        cve_link = (f'<a class="cve-link" href="{esc(fix_url)}" target="_blank" rel="noopener">' +
                    f'{esc(r["cve_id"])}</a>') if fix_url else esc(r["cve_id"])
        copy_btn = (f'<button class="copy-btn" onclick="copyCVE(event,\'{esc(r["cve_id"])}\')"' +
                    f' title="Copy CVE ID">&#x2398;</button>')
        pkg_names = " ".join(p.get("name", "") for p in r["packages"])
        out.append(
            f'<tr class="fr" data-sev="{sev}" data-score="{score_v}" data-status="{esc(r["status"])}"' +
            f' data-repo="{esc(r["repo"])}" data-tag="{esc(r["tag"])}"' +
            f' data-cve="{esc(r["cve_id"])}" data-pkg="{esc(pkg_names)}"' +
            f' data-region="{esc(r["region"])}" data-date="{esc(r["first_seen"])}">' +
            f'<td class="idx">{i}</td>' +
            f'<td class="cve-cell"><code class="cve-id">{cve_link}</code>{copy_btn}</td>' +
            f'<td data-status="{esc(r["status"])}"><span class="status-badge status-{esc(r["status"]).lower().replace(" ", "-")}">{esc(r["status"])}</span></td>' +
            f'<td class="dt-cell">{esc(r["updated_at"])}</td>' +
            f'<td data-sort="{SEVERITY_ORDER.get(sev,9)}">{sev_badge(sev)}</td>' +
            f'<td class="score-cell" data-sort="{score_v or 0}">{score_cell(r["score"], sev)}</td>' +
            f'<td class="pkg-cell">{pkg_html(r["packages"])}</td>' +
            f'<td class="desc-cell">{esc(r["description"])[:300]}{"…" if len(r["description"]) > 300 else ""}</td>' +
            f'<td class="rem-cell">{esc(r["remediation"])[:150]}{"…" if len(str(r.get("remediation",""))) > 150 else ""}</td>' +
            f'<td class="dt-cell" data-sort="{esc(r["first_seen"])}">{ago_txt}<span class="dt-full"{ago_tip}></span></td>' +
            f'<td class="hash-cell"><code title="{esc(r["image_hash"])}">{esc(r["image_hash"])[:16]}…</code></td>' +
            f'<td class="plat-cell">{esc(r["platform"])}</td>' +
            f'<td class="reg-cell">{esc(r["region"])}</td>' +
            f'</tr>'
        )
    return "".join(out)

def render_repo_sections(repo_tag_rows, target_tags, date_filter=None):
    out = []
    repos_sorted = sorted(repo_tag_rows.keys())
    status_heading = (
        f"Status as of {date_filter.isoformat()} (UTC)"
        if date_filter else "Status (current)"
    )

    for repo in repos_sorted:
        tag_dict = repo_tag_rows[repo]
        sc = defaultdict(int)
        total_r = 0
        for rows in tag_dict.values():
            for r in rows:
                sc[r["severity"]] += 1
                total_r += 1

        anchor = repo.replace("-", "_").replace(".", "_")
        crit   = sc.get("CRITICAL", 0)
        high   = sc.get("HIGH", 0)

        tab_btns, tab_contents = [], []
        first = True
        for tag in target_tags:
            rows_list = tag_dict.get(tag, [])
            if not rows_list:
                continue
            tab_id = f"{anchor}_{tag.replace('-','_').replace('.','_')}"
            active = "active" if first else ""
            hidden = "" if first else " hidden"
            first  = False

            tag_sc = defaultdict(int)
            for r in rows_list:
                tag_sc[r["severity"]] += 1

            sev_sum = " ".join(
                f'<span class="mini-badge sev-{s.lower()}">{s[0]} {tag_sc[s]}</span>'
                for s in ["CRITICAL","HIGH","MEDIUM","LOW"] if tag_sc.get(s)
            )
            tab_btns.append(
                f'<button class="tab-btn {active}" onclick="showTab(event,\'{tab_id}\')">'
                f'{tag} <span class="tab-cnt">{len(rows_list)}</span></button>'
            )
            tab_contents.append(
                f'<div id="{tab_id}" class="tab-pane{hidden}">'
                f'<div class="tag-sev-row">{sev_sum}</div>'
                f'<div class="tbl-scroll">'
                f'<table class="ftable">'
                f'<thead><tr>'
                f'<th>#</th>'
                f'<th>CVE ID</th>'
                f'<th>{status_heading}</th>'
                f'<th>Last Updated (UTC)</th>'
                f'<th class="sortable" onclick="sortTable(this,4)" title="Sort by Severity">Severity <span class="sort-icon">&#x21F5;</span></th>'
                f'<th class="sortable" onclick="sortTable(this,5)" title="Sort by Score">Score <span class="sort-icon">&#x21F5;</span></th>'
                f'<th>Vulnerable Package(s)</th><th>Description</th>'
                f'<th>Remediation</th>'
                f'<th class="sortable" onclick="sortTable(this,9)" title="Sort by First Seen">First Seen <span class="sort-icon">&#x21F5;</span></th>'
                f'<th>EC2 Image ID</th><th>Platform</th><th>Region</th>'
                f'</tr></thead>'
                f'<tbody>{render_finding_rows(rows_list)}</tbody>'
                f'</table></div></div>'
            )

        crit_html = (f'<span class="rstat" style="color:#ff4444">Critical <b>{crit}</b></span>'
                     if crit else "")
        high_html = (f'<span class="rstat" style="color:#ff8c00">High <b>{high}</b></span>'
                     if high else "")

        out.append(
            f'<section class="repo-sec" id="{anchor}">'
            f'<div class="repo-hdr" onclick="toggleRepo(\'{anchor}\')" title="Click to collapse/expand">'
            f'<div class="repo-hdr-left"><span class="repo-icon">🖥️</span>'
            f'<h2 class="repo-name">{esc(repo)}</h2></div>'
            f'<div class="repo-hdr-right">'
            f'<span class="rstat">Total <b>{total_r}</b></span>'
            f'{crit_html}{high_html}'
            f'<span class="collapse-btn" id="cbtn-{anchor}">&#x25BC;</span>'
            f'</div></div>'
            f'<div class="repo-body" id="rbody-{anchor}">'
            f'<div class="tab-bar">{"".join(tab_btns)}</div>'
            f'{"".join(tab_contents)}'
            f'</div>'
            f'</section>'
        )
    return "\n".join(out)

def render_summary_rows(repo_tag_rows, target_tags):
    rows = []
    for repo in sorted(repo_tag_rows.keys()):
        tag_dict = repo_tag_rows[repo]
        sc = defaultdict(int)
        total_r = 0

        for tag in target_tags:
            cnt = len(tag_dict.get(tag, []))
            if cnt:
                for r in tag_dict[tag]:
                    sc[r["severity"]] += 1
                    total_r += 1

        anchor = repo.replace("-", "_").replace(".", "_")
        sev_cols = "".join(
            f'<td class="num-cell" style="color:{SEVERITY_COLOR[s]}">{sc.get(s,0) or "—"}</td>'
            for s in ["CRITICAL","HIGH","MEDIUM","LOW"]
        )
        rows.append(
            f'<tr>'
            f'<td><a href="#{anchor}" class="repo-link">{esc(repo)}</a></td>'
            f'{sev_cols}'
            f'<td class="num-cell total-num">{total_r}</td>'
            f'</tr>'
        )
    return "\n".join(rows)

def render_toc(repo_tag_rows):
    items = []
    for repo in sorted(repo_tag_rows.keys()):
        total_r = sum(len(rows) for rows in repo_tag_rows[repo].values())
        sc      = defaultdict(int)
        for rows in repo_tag_rows[repo].values():
            for r in rows:
                sc[r["severity"]] += 1
        crit   = sc.get("CRITICAL", 0)
        anchor = repo.replace("-", "_").replace(".", "_")
        crit_html = f'<span style="color:#ff4444;font-size:10px">⚠ {crit} Critical</span>' if crit else ""
        items.append(
            f'<a href="#{anchor}" class="toc-item">'
            f'<span class="toc-repo">{esc(repo)}</span>'
            f'<span class="toc-cnt">{total_r}</span>{crit_html}</a>'
        )
    return "\n".join(items)

# ──────────────────────────────────────────────────────────────────────────────
#  HTML TEMPLATE
# ──────────────────────────────────────────────────────────────────────────────
CSS = r"""
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root{--bg:#080c14;--surf:#0f1320;--surf2:#161b2d;--surf3:#1d2340;--border:#232845;--border2:#2d3558;--text:#e2e8f8;--muted:#64748b;--accent:#6366f1;--accent2:#818cf8}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);font-size:13px;line-height:1.5}
a{color:var(--accent2);text-decoration:none}a:hover{text-decoration:underline}
code{font-family:'JetBrains Mono',monospace}
.muted{color:var(--muted)}

/* HEADER */
.hdr{background:linear-gradient(135deg,#080c14 0%,#0d1030 45%,#10082a 100%);border-bottom:1px solid var(--border);padding:36px 48px 28px;position:relative;overflow:hidden}
.hdr::after{content:'';position:absolute;top:-120px;right:-80px;width:400px;height:400px;border-radius:50%;background:radial-gradient(circle,#6366f118 0%,transparent 70%);pointer-events:none}
.hdr-top{display:flex;align-items:center;gap:14px;margin-bottom:6px}
.hdr-icon{font-size:32px}
.hdr-title{font-size:26px;font-weight:800;letter-spacing:-.5px;background:linear-gradient(90deg,#6366f1,#a78bfa,#38bdf8);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.hdr-sub{color:var(--muted);font-size:13px;margin-top:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.hdr-meta{display:flex;gap:20px;margin-top:14px;flex-wrap:wrap}
.hdr-meta-item{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)}
.hdr-meta-item strong{color:var(--text)}

/* STATS */
.stats-row{display:flex;gap:12px;flex-wrap:wrap;padding:20px 48px;background:var(--surf);border-bottom:1px solid var(--border)}
.sc{flex:1;min-width:100px;background:var(--surf2);border:1px solid var(--border);border-radius:12px;padding:16px;text-align:center;transition:transform .2s,box-shadow .2s}
.sc:hover{transform:translateY(-3px);box-shadow:0 8px 24px #0006}
.sc-val{font-size:28px;font-weight:800;line-height:1}
.sc-lbl{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px;margin-top:6px}

/* SEV BAR */
.sev-wrap{padding:14px 48px;background:var(--surf);border-bottom:1px solid var(--border)}
.sev-wrap-title{font-size:10px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin-bottom:8px}
.sev-bar{display:flex;height:22px;border-radius:6px;overflow:hidden;border:1px solid var(--border2)}
.sev-seg{transition:opacity .2s;cursor:default}.sev-seg:hover{opacity:.75}
.sev-legend{display:flex;gap:16px;margin-top:10px;flex-wrap:wrap}
.leg-item{display:flex;align-items:center;gap:5px;font-size:12px}
.leg-dot{width:10px;height:10px;border-radius:3px;flex-shrink:0}

/* FILTER BAR */
.filter-bar{position:sticky;top:0;z-index:200;display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:10px 48px;background:rgba(8,12,20,.93);backdrop-filter:blur(12px);border-bottom:1px solid var(--border)}
.fb-label{font-size:11px;color:var(--muted);white-space:nowrap;font-weight:600}
.fb-sel,.fb-inp{background:var(--surf2);border:1px solid var(--border2);color:var(--text);padding:5px 10px;border-radius:6px;font-size:12px;font-family:inherit}
.fb-sel:focus,.fb-inp:focus{outline:none;border-color:var(--accent)}
.fb-inp{min-width:200px}
.fb-count{font-size:11px;color:var(--muted);margin-left:auto;white-space:nowrap}

/* TOC */
.toc-wrap{padding:24px 48px 0}
.sec-title{font-size:15px;font-weight:700;margin-bottom:14px;display:flex;align-items:center;gap:8px}
.toc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:8px}
.toc-item{background:var(--surf2);border:1px solid var(--border);border-radius:8px;padding:10px 14px;display:flex;align-items:center;gap:8px;transition:all .2s;color:var(--text)}
.toc-item:hover{border-color:var(--accent);transform:translateX(4px);color:var(--accent2)}
.toc-repo{flex:1;font-weight:500}
.toc-cnt{background:var(--surf3);border:1px solid var(--border2);border-radius:10px;padding:1px 8px;font-size:11px;color:var(--muted)}

/* SUMMARY TABLE */
.sum-wrap{padding:24px 48px}
.sum-tbl-wrap{border:1px solid var(--border);border-radius:10px;overflow:hidden}
table.sum-tbl{width:100%;border-collapse:collapse}
.sum-tbl th{background:var(--surf2);padding:10px 14px;font-size:10px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);border-bottom:1px solid var(--border);white-space:nowrap}
.sum-tbl td{padding:9px 14px;border-bottom:1px solid var(--border);vertical-align:middle}
.sum-tbl tr:last-child td{border-bottom:none}
.sum-tbl tr:hover td{background:var(--surf2)}
.repo-link{color:#a78bfa;font-weight:600}.repo-link:hover{color:#c4b5fd}
.num-cell{text-align:center;font-weight:700}
.total-num{color:var(--text)!important}
.tags-cell{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.tag-pill{border-radius:12px;padding:2px 10px;font-size:11px;font-weight:600;border:1px solid}

/* REPO SECTIONS */
.content{padding:0 48px 60px}
.repo-sec{margin-bottom:32px;border:1px solid var(--border);border-radius:14px;overflow:hidden;scroll-margin-top:130px}
.repo-hdr{display:flex;align-items:center;justify-content:space-between;padding:14px 20px;background:linear-gradient(90deg,var(--surf2) 0%,#13103a 100%);border-bottom:1px solid var(--border)}
.repo-hdr-left{display:flex;align-items:center;gap:10px}
.repo-hdr-right{display:flex;gap:10px;align-items:center}
.repo-icon{font-size:16px}
.repo-name{font-size:15px;font-weight:700}
.rstat{background:var(--surf);border:1px solid var(--border);border-radius:16px;padding:2px 11px;font-size:11px}

/* TABS */
.tab-bar{display:flex;gap:4px;padding:8px 14px 0;background:var(--surf);border-bottom:1px solid var(--border)}
.tab-btn{background:transparent;border:1px solid transparent;border-bottom:none;border-radius:6px 6px 0 0;color:var(--muted);padding:6px 14px;cursor:pointer;font-size:12px;font-weight:600;font-family:inherit;display:flex;align-items:center;gap:6px;transition:all .15s}
.tab-btn.active,.tab-btn:hover{background:var(--surf2);border-color:var(--border);color:var(--text)}
.tab-cnt{background:var(--accent);color:#fff;border-radius:8px;padding:1px 7px;font-size:10px}
.tab-pane{padding:14px;background:var(--surf)}
.tab-pane.hidden{display:none}
.tag-sev-row{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;align-items:center}
.mini-badge{border-radius:10px;padding:2px 8px;font-size:11px;font-weight:700;border:1px solid}
.mini-badge.sev-critical{background:#ff444415;border-color:#ff444455;color:#ff4444}
.mini-badge.sev-high{background:#ff8c0015;border-color:#ff8c0055;color:#ff8c00}
.mini-badge.sev-medium{background:#f5c51815;border-color:#f5c51855;color:#f5c518}
.mini-badge.sev-low{background:#4caf5015;border-color:#4caf5055;color:#4caf50}
.mini-badge.sev-informational{background:#2196f315;border-color:#2196f355;color:#2196f3}

/* FINDINGS TABLE */
.tbl-scroll{overflow-x:auto;border-radius:8px;border:1px solid var(--border)}
table.ftable{width:100%;border-collapse:collapse;font-size:12px}
.ftable th{background:var(--surf3);padding:9px 11px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);border-bottom:1px solid var(--border);white-space:nowrap;position:sticky;top:0}
.ftable td{padding:9px 11px;border-bottom:1px solid var(--border);vertical-align:top}
.ftable tr:last-child td{border-bottom:none}
.ftable tr.fr:hover td{background:var(--surf2)}
.idx{color:var(--muted);font-size:10px;min-width:28px;text-align:center}
.cve-cell{min-width:170px}
.cve-id{font-size:11px;color:#93c5fd;background:#1e3a5f33;padding:2px 7px;border-radius:4px}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:10px;font-weight:700;white-space:nowrap}
.sev-critical{background:#ff444420;color:#ff4444;border:1px solid #ff444455}
.sev-high{background:#ff8c0020;color:#ff8c00;border:1px solid #ff8c0055}
.sev-medium{background:#f5c51820;color:#f5c518;border:1px solid #f5c51855}
.sev-low{background:#4caf5020;color:#4caf50;border:1px solid #4caf5055}
.sev-informational{background:#2196f320;color:#2196f3;border:1px solid #2196f355}
.sev-untriaged{background:#9e9e9e20;color:#9e9e9e;border:1px solid #9e9e9e55}
.score{font-size:15px;font-weight:800}
.score-na{color:var(--muted)}
.score-cell{text-align:center;min-width:50px}
.pkg-cell{max-width:230px;min-width:180px}
.pkg-item{margin-bottom:5px}
.pkg-name{font-weight:600;color:#e2e8f0}
.pkg-ver{color:var(--muted);font-size:11px}
.fix-ver{color:#4ade80;font-size:11px;font-weight:600}
.pkg-path{color:#475569;font-size:10px;word-break:break-all;margin-top:1px}
.desc-cell{max-width:280px;color:#94a3b8;font-size:11px}
.rem-cell{max-width:190px;color:#94a3b8;font-size:11px}
.status-badge{display:inline-block;padding:3px 8px;border-radius:12px;font-size:10px;font-weight:700}
.status-active{color:#4ade80;background:#4ade801a}
.status-suppressed{color:#f5c518;background:#f5c5181a}
.status-closed{color:#94a3b8;background:#94a3b81a}
.status-history-unavailable{color:#f87171;background:#f871711a}
.dt-cell{min-width:120px;color:var(--muted);font-size:11px;white-space:nowrap}
.hash-cell{min-width:110px;color:#475569;font-size:10px}
.plat-cell{color:var(--muted);font-size:11px;white-space:nowrap}
.reg-cell{color:var(--muted);font-size:11px;white-space:nowrap}

/* FOOTER */
.footer{text-align:center;padding:24px;color:var(--muted);font-size:11px;border-top:1px solid var(--border)}

/* SCROLL TOP */
.scroll-top{position:fixed;bottom:28px;right:28px;z-index:999;width:42px;height:42px;border-radius:50%;border:none;background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;font-size:18px;cursor:pointer;box-shadow:0 4px 20px #6366f144;transition:all .2s;display:flex;align-items:center;justify-content:center}
.scroll-top:hover{transform:translateY(-3px);box-shadow:0 8px 28px #6366f166}

@media print{.filter-bar,.scroll-top{display:none}.tab-pane{display:block!important}}

/* ── LIGHT THEME ─────────────────────────────────────────────────────────── */
body.light{--bg:#f1f5fb;--surf:#ffffff;--surf2:#e8edf7;--surf3:#dde3ef;--border:#c8d3e8;--border2:#b0bdd0;--text:#1a2035;--muted:#5a6480;--accent:#4f46e5;--accent2:#4338ca}
body.light .hdr{background:linear-gradient(135deg,#f1f5fb 0%,#e8edf8 45%,#eceaf8 100%)}
body.light .hdr-title{background:linear-gradient(90deg,#4f46e5,#7c3aed,#0891b2);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
body.light .hdr::after{background:radial-gradient(circle,#6366f128 0%,transparent 70%)}
body.light .filter-bar{background:rgba(241,245,251,.95)}
body.light .scroll-top{background:linear-gradient(135deg,#4f46e5,#7c3aed)}
body.light .repo-hdr{background:linear-gradient(90deg,#e8edf7 0%,#ebe8f8 100%)}
body.light .cve-id{color:#3b82f6;background:#eff6ff}
body.light .sc:hover{box-shadow:0 8px 24px #0001}
body.light .toc-item:hover{border-color:var(--accent)}
body.light code{color:#1e40af}

/* ── THEME TOGGLE BUTTON ─────────────────────────────────────────────────── */
.theme-toggle{position:absolute;top:20px;right:24px;display:flex;align-items:center;gap:6px;background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.2);border-radius:24px;padding:7px 16px;cursor:pointer;font-size:12px;font-weight:600;color:var(--text);font-family:inherit;backdrop-filter:blur(10px);transition:all .22s;z-index:20;letter-spacing:.3px}
.theme-toggle:hover{background:rgba(255,255,255,.18);border-color:var(--accent);transform:translateY(-2px);box-shadow:0 4px 16px #6366f130}
.theme-toggle::before{content:'\2600\FE0F';font-size:14px;line-height:1}
.theme-toggle[data-mode='light']::before{content:'\1F319'}
body.light .theme-toggle{background:rgba(0,0,0,.06);border-color:rgba(0,0,0,.16);color:var(--text)}
body.light .theme-toggle:hover{background:rgba(0,0,0,.11);border-color:var(--accent);box-shadow:0 4px 16px #4f46e520}

/* ── SORTABLE HEADERS ──────────────────────────────────────────────────── */
.ftable th.sortable{cursor:pointer;user-select:none}
.ftable th.sortable:hover{color:var(--accent2)}
.sort-icon{opacity:.4;font-size:9px}
.ftable th.sort-asc .sort-icon,.ftable th.sort-desc .sort-icon{opacity:1;color:var(--accent2)}
.ftable th.sort-asc .sort-icon::after{content:' \25B2'}
.ftable th.sort-desc .sort-icon::after{content:' \25BC'}

/* ── COPY CVE BUTTON ───────────────────────────────────────────────────── */
.cve-link{color:#93c5fd;text-decoration:none}
.cve-link:hover{text-decoration:underline;color:#bfdbfe}
.copy-btn{background:none;border:none;cursor:pointer;color:var(--muted);font-size:13px;padding:0 3px;opacity:0;transition:opacity .15s,color .15s;vertical-align:middle}
.fr:hover .copy-btn{opacity:1}
.copy-btn:hover{color:var(--accent2)}
.copy-btn.copied{color:#4ade80;opacity:1}

/* ── EXPORT BUTTONS ────────────────────────────────────────────────────── */
.exp-btn{background:var(--surf2);border:1px solid var(--border2);color:var(--text);padding:5px 11px;border-radius:6px;font-size:11px;font-weight:600;font-family:inherit;cursor:pointer;transition:all .18s;white-space:nowrap}
.exp-btn:hover{background:var(--accent);border-color:var(--accent);color:#fff;transform:translateY(-1px)}

/* ── SEARCH HIGHLIGHT ──────────────────────────────────────────────────── */
mark.hl{background:#fbbf2440;color:inherit;border-radius:2px;padding:0 1px}
body.light mark.hl{background:#fbbf2466}

/* ── COLLAPSE / EXPAND ────────────────────────────────────────────────── */
.repo-hdr{cursor:pointer}
.collapse-btn{font-size:11px;color:var(--muted);transition:transform .2s;display:inline-block;margin-left:6px}
.repo-sec.collapsed .collapse-btn{transform:rotate(-90deg)}
.repo-body{transition:max-height .3s ease}
.repo-sec.collapsed .repo-body{display:none}

/* ── DAYS AGO ───────────────────────────────────────────────────────── */
.dt-full{font-size:10px;color:var(--muted);margin-left:4px}

/* ── FILTER BAR EXTRAS ───────────────────────────────────────────────── */
.fb-updated{font-size:10px;color:var(--muted);white-space:nowrap;border-left:1px solid var(--border);padding-left:12px}

/* ── PRINT FIX ────────────────────────────────────────────────────────── */
@media print{.filter-bar,.scroll-top,.copy-btn,.exp-btn,.collapse-btn{display:none!important}.tab-pane{display:block!important}.tab-pane.hidden{display:block!important}.repo-sec.collapsed .repo-body{display:block!important}}
"""

JS = """
function showTab(evt, id) {
  evt.stopPropagation();
  const sec = evt.target.closest('.repo-sec');
  sec.querySelectorAll('.tab-pane').forEach(p => p.classList.add('hidden'));
  sec.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.remove('hidden');
  evt.target.classList.add('active');
}
document.querySelectorAll('.repo-sec').forEach(sec => {
  const panes = sec.querySelectorAll('.tab-pane');
  const btns  = sec.querySelectorAll('.tab-btn');
  panes.forEach((p,i) => { if(i > 0) p.classList.add('hidden'); });
  btns.forEach((b,i)  => { if(i > 0) b.classList.remove('active'); });
});

function escRE(s){return s.replace(/[.*+?^${}()|[\\]\\\\]/g,'\\\\$&');}
function highlightText(node, q) {
  if(!q) return;
  const walk = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
  const hits = [];
  let n;
  while((n = walk.nextNode())) {
    if(n.parentNode.nodeName === 'MARK') continue;
    if(n.parentNode.nodeName === 'SCRIPT' || n.parentNode.nodeName === 'STYLE') continue;
    if(n.nodeValue.toLowerCase().includes(q)) hits.push(n);
  }
  hits.forEach(n => {
    const re = new RegExp('(' + escRE(q) + ')', 'gi');
    const frag = document.createDocumentFragment();
    n.nodeValue.split(re).forEach(part => {
      if(part.toLowerCase() === q) {
        const m = document.createElement('mark');
        m.className = 'hl';
        m.textContent = part;
        frag.appendChild(m);
      } else {
        frag.appendChild(document.createTextNode(part));
      }
    });
    n.parentNode.replaceChild(frag, n);
  });
}
function clearHighlights(container){
  container.querySelectorAll('mark.hl').forEach(m => {
    m.outerHTML = m.textContent;
  });
}

function applyFilters() {
  const sev  = document.getElementById('f-sev').value;
  const q    = document.getElementById('f-q').value.toLowerCase().trim();
  let vis = 0;
  document.querySelectorAll('tr.fr').forEach(row => {
    const ok = (!sev  || row.dataset.sev  === sev)
            && (!q    || row.textContent.toLowerCase().includes(q));
    row.style.display = ok ? '' : 'none';
    if(ok) vis++;
  });
  const el = document.getElementById('vis-count');
  if(el) el.textContent = `Showing ${vis} of ${document.querySelectorAll('tr.fr').length} findings`;
  document.querySelectorAll('tbody').forEach(tb => { clearHighlights(tb); if(q) highlightText(tb, q); });
}
applyFilters();

function sortTable(th, colIdx) {
  const tbody = th.closest('table').querySelector('tbody');
  const asc = th.classList.contains('sort-asc');
  th.closest('thead').querySelectorAll('th').forEach(h => h.classList.remove('sort-asc','sort-desc'));
  th.classList.add(asc ? 'sort-desc' : 'sort-asc');
  const rows = Array.from(tbody.querySelectorAll('tr'));
  rows.sort((a,b) => {
    const av = a.cells[colIdx]?.dataset?.sort ?? a.cells[colIdx]?.textContent ?? '';
    const bv = b.cells[colIdx]?.dataset?.sort ?? b.cells[colIdx]?.textContent ?? '';
    const an = parseFloat(av), bn = parseFloat(bv);
    const cmp = isNaN(an)||isNaN(bn) ? av.localeCompare(bv) : an - bn;
    return asc ? -cmp : cmp;
  });
  rows.forEach(r => tbody.appendChild(r));
}

function copyCVE(evt, cveId) {
  evt.stopPropagation();
  evt.preventDefault();
  const btn = evt.currentTarget;
  navigator.clipboard.writeText(cveId).then(() => {
    btn.classList.add('copied');
    btn.title = 'Copied!';
    setTimeout(() => { btn.classList.remove('copied'); btn.title = 'Copy CVE ID'; }, 1500);
  }).catch(() => {
    prompt('Copy CVE ID:', cveId);
  });
}

function toggleRepo(anchor) {
  const sec  = document.getElementById(anchor);
  if(!sec) return;
  sec.classList.toggle('collapsed');
}

function exportCSV() {
  const rows = Array.from(document.querySelectorAll('tr.fr')).filter(r => r.style.display !== 'none');
  if(!rows.length){alert('No visible findings to export.');return;}
  const cols = ['CVE ID','Status','Severity','Score','Instance ID','Region','First Seen','Packages'];
  const csv  = [cols.join(',')];
  rows.forEach(r => {
    const d = r.dataset;
    csv.push([
      '"'+d.cve+'"','"'+d.status+'"','"'+d.sev+'"','"'+d.score+'"',
      '"'+d.repo+'"','"'+d.region+'"','"'+d.date+'"','"'+d.pkg+'"'
    ].join(','));
  });
  const blob = new Blob([csv.join('\\n')], {type:'text/csv'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'cve_report_' + new Date().toISOString().slice(0,10) + '.csv';
  a.click();
}

function exportJSON() {
  const rows = Array.from(document.querySelectorAll('tr.fr')).filter(r => r.style.display !== 'none');
  if(!rows.length){alert('No visible findings to export.');return;}
  const data = rows.map(r => ({cve_id:r.dataset.cve,status:r.dataset.status,severity:r.dataset.sev,score:r.dataset.score,instance_id:r.dataset.repo,region:r.dataset.region,first_seen:r.dataset.date,packages:r.dataset.pkg}));
  const blob = new Blob([JSON.stringify(data,null,2)], {type:'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'cve_report_' + new Date().toISOString().slice(0,10) + '.json';
  a.click();
}
function toggleTheme(){
  const body=document.body;
  const btn=document.getElementById('theme-btn');
  const lbl=btn?btn.querySelector('.tt-lbl'):null;
  if(body.classList.contains('light')){
    body.classList.remove('light');
    if(lbl)lbl.textContent='Light Mode';
    if(btn)btn.setAttribute('data-mode','dark');
    try{localStorage.setItem('rpt-theme','dark');}catch(e){}
  }else{
    body.classList.add('light');
    if(lbl)lbl.textContent='Dark Mode';
    if(btn)btn.setAttribute('data-mode','light');
    try{localStorage.setItem('rpt-theme','light');}catch(e){}
  }
}
(function(){
  try{
    if(localStorage.getItem('rpt-theme')==='light'){
      document.body.classList.add('light');
      const btn=document.getElementById('theme-btn');
      if(btn){
        const lbl=btn.querySelector('.tt-lbl');
        if(lbl)lbl.textContent='Dark Mode';
        btn.setAttribute('data-mode','light');
      }
    }
  }catch(e){}
})();
"""

def build_html(
    title, account_id, regions, target_tags,
    repo_tag_rows, severity_counts, tag_counts, all_cve_ids, now_str,
    date_filter=None,
):
    total   = sum(len(r) for td in repo_tag_rows.values() for r in td.values())
    repos   = sorted(repo_tag_rows.keys())

    tag_pills_str = "  ".join(tag_pill_html(t) for t in target_tags)
    regions_str   = ", ".join(regions)
    tags_str      = " · ".join(target_tags)

    stat_cards = "".join([
        render_stat_card("Total Findings",  total,                              "#a78bfa"),
        render_stat_card("Critical",        severity_counts.get("CRITICAL",0),  "#ff4444"),
        render_stat_card("High",            severity_counts.get("HIGH",0),      "#ff8c00"),
        render_stat_card("Medium",          severity_counts.get("MEDIUM",0),    "#f5c518"),
        render_stat_card("Low",             severity_counts.get("LOW",0),       "#4caf50"),
        render_stat_card("Instances",       len(repos),                         "#38bdf8"),
        render_stat_card("Unique CVEs",     len(all_cve_ids),                   "#f472b6"),
    ] + [
        render_stat_card(f'"{t}" instance', tag_counts.get(t, 0), "#a78bfa")
        for t in target_tags
    ])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>

<header class="hdr">
  <button class="theme-toggle" id="theme-btn" onclick="toggleTheme()" title="Toggle light / dark theme"><span class="tt-lbl">Light Mode</span></button>
  <div class="hdr-top">
    <span class="hdr-icon">🛡️</span>
    <h1 class="hdr-title">{esc(title)}</h1>
  </div>
  <div class="hdr-sub">
    EC2 instance vulnerability findings for: {tag_pills_str}
  </div>
  <div class="hdr-meta">
    <div class="hdr-meta-item">📅 Generated: <strong>{now_str}</strong></div>
    <div class="hdr-meta-item">🏢 Account: <strong>{account_id}</strong></div>
    <div class="hdr-meta-item">🌎 Regions: <strong>{regions_str}</strong></div>
    <div class="hdr-meta-item">🖥️ Instances: <strong>{len(repos)}</strong></div>
    <div class="hdr-meta-item">🔍 Total Findings: <strong>{total}</strong></div>
    <div class="hdr-meta-item">🐛 Unique CVEs: <strong>{len(all_cve_ids)}</strong></div>
    {f'<div class="hdr-meta-item">📅 Status as of (UTC): <strong>{date_filter.isoformat()}</strong> — reconstructed from Security Hub history where available</div>' if date_filter else ''}
  </div>
</header>

<div class="stats-row">{stat_cards}</div>

<div class="sev-wrap">
  <div class="sev-wrap-title">Severity Distribution</div>
  {render_sev_bar(severity_counts, total)}
  <div class="sev-legend">{render_sev_legend(severity_counts)}</div>
</div>

<div class="filter-bar">
  <span class="fb-label">&#x1F50E; Filter:</span>
  <select class="fb-sel" id="f-sev" onchange="applyFilters()">
    <option value="">All Severities</option>
    <option>CRITICAL</option><option>HIGH</option>
    <option>MEDIUM</option><option>LOW</option><option>INFORMATIONAL</option>
  </select>
  <input class="fb-inp" id="f-q" type="text"
    placeholder="Search CVE ID, package, description&#x2026;" oninput="applyFilters()">
  <span class="fb-count" id="vis-count"></span>
  <button class="exp-btn" onclick="exportCSV()" title="Export visible findings as CSV">&#x2B07; CSV</button>
  <button class="exp-btn" onclick="exportJSON()" title="Export visible findings as JSON">&#x2B07; JSON</button>
  <span class="fb-updated">Generated {now_str}</span>
</div>

<div class="toc-wrap">
  <div class="sec-title">📋 Instance Index</div>
  <div class="toc-grid">{render_toc(repo_tag_rows)}</div>
</div>

<div class="sum-wrap">
  <div class="sec-title">📊 Instance Summary</div>
  <div class="sum-tbl-wrap">
  <table class="sum-tbl">
    <thead>
      <tr>
        <th>Instance ID</th>
        <th style="color:#ff4444">Critical</th>
        <th style="color:#ff8c00">High</th>
        <th style="color:#f5c518">Medium</th>
        <th style="color:#4caf50">Low</th>
        <th>Total</th>
      </tr>
    </thead>
    <tbody>{render_summary_rows(repo_tag_rows, target_tags)}</tbody>
  </table>
  </div>
</div>

<div class="content">
  {render_repo_sections(repo_tag_rows, target_tags, date_filter)}
</div>

<footer class="footer">
  🛡️ AWS Inspector CVE Report &nbsp;|&nbsp; Account {account_id}
  &nbsp;|&nbsp; Instance IDs: {esc(tags_str)} &nbsp;|&nbsp; Generated {now_str}
</footer>

<button class="scroll-top" onclick="window.scrollTo({{top:0,behavior:'smooth'}})">↑</button>
<script>{JS}</script>
</body>
</html>"""


# ──────────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────────
def main():
    args = parse_args()

    print("=" * 65)
    print("  AWS Inspector EC2 Instance CVE Report Generator")
    print("=" * 65)
    print(f"  Instances: {args.instance_ids}")
    print(f"  Regions : {args.regions}")
    print(f"  Output  : {args.output}")
    if args.profile:
        print(f"  Profile : {args.profile}")
    if args.cache_dir:
        print(f"  Cache   : {args.cache_dir}")
    if args.date:
        print(f"  Status  : As of {args.date.isoformat()} (UTC; Security Hub history)")
    else:
        print("  Date    : Current findings")
    print()

    # Resolve account
    print("Getting AWS account info...")
    account_id = get_account_id(args.profile)
    print(f"  Account ID: {account_id}")

    report_title = args.title or f"AWS Inspector EC2 Instance CVE Report — Account {account_id}"

    # Fetch from all regions (in parallel)
    print("\nFetching findings from AWS Inspector...")
    if args.min_score is not None:
        print(f"  Min score       : {args.min_score}")
    all_raw = []
    failed_regions = []
    workers = min(len(args.regions), 8)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(
                fetch_all_findings, r,
                args.instance_ids,
                args.profile, args.cache_dir, args.no_cache, args.date,
            ): r for r in args.regions
        }
        for future in as_completed(futures):
            region = futures[future]
            try:
                all_raw.extend(future.result())
            except Exception as exc:
                failed_regions.append(region)
                print(f"  [{region}] FAILED: {exc}", flush=True)

    if failed_regions:
        print(f"\nERROR: Could not fetch all findings from regions: {failed_regions}")
        sys.exit(1)
    if not all_raw:
        if args.date:
            print(f"\n⚠️  No findings existed for the requested instances on {args.date.isoformat()} (UTC).")
        else:
            print(f"\n⚠️  No Inspector findings returned for instances: {args.instance_ids}")
        sys.exit(0)

    # Process
    print("\nProcessing findings...")
    historical_statuses = (
        resolve_historical_statuses(all_raw, args.date, args.profile)
        if args.date else {}
    )
    repo_tag_rows, severity_counts, tag_counts, all_cve_ids = process_findings(
        all_raw, args.instance_ids, args.severity,
        min_score=args.min_score,
        date_filter=args.date,
        historical_statuses=historical_statuses,
    )

    total = sum(len(r) for td in repo_tag_rows.values() for r in td.values())
    repos = sorted(repo_tag_rows.keys())

    print(f"  Filtered findings : {total}")
    print(f"  Instances         : {len(repos)}")
    print(f"  Severity          : {dict(severity_counts)}")
    print(f"  Unique CVEs       : {len(all_cve_ids)}")

    if total == 0:
        if args.date:
            print(f"\n⚠️  No findings matched the requested filters for {args.date.isoformat()} (UTC).")
        else:
            print(f"\n⚠️  No findings were returned for instances: {args.instance_ids}")
        sys.exit(0)

    # Build HTML
    print("\nGenerating HTML report...")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    html = build_html(
        report_title, account_id, args.regions, args.instance_ids,
        repo_tag_rows, severity_counts, tag_counts, all_cve_ids, now_str,
        date_filter=args.date,
    )

    # Write output
    out_path = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(out_path) if os.path.dirname(out_path) else ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    size_kb = os.path.getsize(out_path) / 1024
    print(f"\n{'='*65}")
    print(f"  ✅  Report saved → {out_path}")
    print(f"      Size          : {size_kb:.0f} KB")
    print(f"      Total findings: {total}")
    print(f"      Instances     : {len(repos)}")
    print(f"      Unique CVEs   : {len(all_cve_ids)}")
    print(f"{'='*65}")


if __name__ == "__main__":
    main()
