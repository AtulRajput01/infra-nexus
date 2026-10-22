#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║          AWS Inspector CVE Report Generator                      ║
║                                                                  ║
║  Fetches ALL findings from AWS Inspector for ECR container       ║
║  images matching specified image tags, across one or more        ║
║  regions, then generates a beautiful self-contained HTML report. ║
║                                                                  ║
║  Usage:                                                          ║
║    python3 inspector_cve_report.py                               ║
║    python3 inspector_cve_report.py --tags prod prod-v2 prodv2    ║
║    python3 inspector_cve_report.py --regions us-east-1           ║
║    python3 inspector_cve_report.py --profile myprofile           ║
║    python3 inspector_cve_report.py --output /tmp/report.html     ║
╚══════════════════════════════════════════════════════════════════╝
"""

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import datetime

# ──────────────────────────────────────────────────────────────────────────────
#  CONSTANTS / DEFAULTS
# ──────────────────────────────────────────────────────────────────────────────
DEFAULT_TAGS    = ["prod", "prod-v2", "prodv2"]
DEFAULT_REGIONS = ["us-east-1", "us-west-2"]
DEFAULT_OUTPUT  = "cve_report.html"
PAGE_SIZE       = 100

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
        description="Generate AWS Inspector CVE HTML report for ECR container images.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--tags", nargs="+", default=DEFAULT_TAGS, metavar="TAG",
        help=f"Image tags to filter (default: {DEFAULT_TAGS})",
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
    return p.parse_args()


# ──────────────────────────────────────────────────────────────────────────────
#  AWS HELPERS
# ──────────────────────────────────────────────────────────────────────────────
def aws_cmd(args, profile=None):
    """Run an AWS CLI command and return parsed JSON output."""
    cmd = ["aws"] + args + ["--output", "json"]
    if profile:
        cmd = ["aws", "--profile", profile] + args[1:] + ["--output", "json"]
        # Rebuild properly
        cmd = ["aws", "--profile", profile] + args + ["--output", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"AWS CLI error: {result.stderr.strip()}")
    return json.loads(result.stdout)


def get_account_id(profile=None):
    try:
        data = aws_cmd(["sts", "get-caller-identity"], profile)
        return data.get("Account", "unknown")
    except Exception:
        return "unknown"


def fetch_all_findings(region, profile=None, cache_dir=None, no_cache=False):
    """
    Fetch ALL ECR container findings from AWS Inspector in a given region.
    Pages through all results and returns a flat list of finding dicts.
    Optionally caches pages to disk for faster re-runs.
    """
    print(f"  [{region}] Fetching Inspector findings...", flush=True)

    if cache_dir:
        region_cache = os.path.join(cache_dir, region)
        os.makedirs(region_cache, exist_ok=True)
    else:
        region_cache = None

    ecr_filter = json.dumps({
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}]
    })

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
                "--filter-criteria", ecr_filter,
                "--max-results", str(PAGE_SIZE),
            ]
            if next_token:
                cmd_args += ["--next-token", next_token]

            try:
                data = aws_cmd(cmd_args, profile)
            except Exception as e:
                print(f"    ERROR on page {page}: {e}", flush=True)
                break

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


# ──────────────────────────────────────────────────────────────────────────────
#  DATA PROCESSING
# ──────────────────────────────────────────────────────────────────────────────
def process_findings(all_raw, target_tags, severity_filter=None):
    """
    Deduplicate by findingArn, then filter for images matching target_tags.
    Returns:
      - repo_tag_rows  : dict[repo][tag] = [row, ...]
      - severity_counts: dict[severity] = int
      - tag_counts     : dict[tag] = int
      - all_cve_ids    : set of CVE IDs
    """
    target_set = set(target_tags)

    # Deduplicate
    seen, unique = set(), []
    for f in all_raw:
        arn = f.get("findingArn", "")
        if arn and arn in seen:
            continue
        if arn:
            seen.add(arn)
        unique.append(f)

    print(f"\n  Raw findings  : {len(all_raw)}")
    print(f"  After dedup   : {len(unique)}")

    repo_tag_rows  = defaultdict(lambda: defaultdict(list))
    severity_counts = defaultdict(int)
    tag_counts      = defaultdict(int)
    all_cve_ids     = set()

    for finding in unique:
        sev = finding.get("severity", "UNTRIAGED")
        if severity_filter and sev not in severity_filter:
            continue

        for res in finding.get("resources", []):
            det   = res.get("details", {}).get("awsEcrContainerImage", {})
            repo  = det.get("repositoryName", "unknown")
            tags  = det.get("imageTags", [])
            region = res.get("region", "")

            matched = [t for t in tags if t in target_set]
            if not matched:
                continue

            pvd       = finding.get("packageVulnerabilityDetails", {})
            cve_id    = pvd.get("vulnerabilityId") or finding.get("title", "N/A")
            score     = finding.get("inspectorScore")
            cvss_list = pvd.get("cvss", [])
            vuln_pkgs = pvd.get("vulnerablePackages", [])

            all_cve_ids.add(cve_id)
            severity_counts[sev] += 1

            row = {
                "cve_id":      cve_id,
                "severity":    sev,
                "score":       score,
                "cvss_vector": cvss_list[0].get("scoringVector", "") if cvss_list else "",
                "title":       finding.get("title", ""),
                "description": finding.get("description", ""),
                "status":      finding.get("status", ""),
                "first_seen":  str(finding.get("firstObservedAt", ""))[:19].replace("T", " "),
                "last_seen":   str(finding.get("lastObservedAt",  ""))[:19].replace("T", " "),
                "packages":    vuln_pkgs,
                "remediation": finding.get("remediation", {}).get("recommendation", {}).get("text", ""),
                "fix_url":     pvd.get("sourceUrl", ""),
                "image_hash":  det.get("imageHash", ""),
                "platform":    det.get("platform", ""),
                "pushed_at":   str(det.get("pushedAt", ""))[:19].replace("T", " "),
                "region":      region,
                "repo":        repo,
                "tag":         matched[0],
                "all_tags":    tags,
            }

            for tag in matched:
                tag_counts[tag] += 1
                repo_tag_rows[repo][tag].append(row)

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
        sev = r["severity"]
        out.append(
            f'<tr class="fr" data-sev="{sev}" data-repo="{esc(r["repo"])}" data-tag="{esc(r["tag"])}">'
            f'<td class="idx">{i}</td>'
            f'<td class="cve-cell"><code class="cve-id">{esc(r["cve_id"])}</code></td>'
            f'<td>{sev_badge(sev)}</td>'
            f'<td class="score-cell">{score_cell(r["score"], sev)}</td>'
            f'<td class="pkg-cell">{pkg_html(r["packages"])}</td>'
            f'<td class="desc-cell">{esc(r["description"])[:300]}{"…" if len(r["description"]) > 300 else ""}</td>'
            f'<td class="rem-cell">{esc(r["remediation"])[:150]}{"…" if len(str(r.get("remediation",""))) > 150 else ""}</td>'
            f'<td class="dt-cell">{r["first_seen"]}</td>'
            f'<td class="hash-cell"><code title="{esc(r["image_hash"])}">{esc(r["image_hash"])[:16]}…</code></td>'
            f'<td class="plat-cell">{esc(r["platform"])}</td>'
            f'<td class="reg-cell">{esc(r["region"])}</td>'
            f'</tr>'
        )
    return "".join(out)

def render_repo_sections(repo_tag_rows, target_tags):
    out = []
    repos_sorted = sorted(repo_tag_rows.keys())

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
                f'<th>#</th><th>CVE ID</th><th>Severity</th><th>Score</th>'
                f'<th>Vulnerable Package(s)</th><th>Description</th>'
                f'<th>Remediation</th><th>First Seen</th>'
                f'<th>Image Digest</th><th>Platform</th><th>Region</th>'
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
            f'<div class="repo-hdr">'
            f'<div class="repo-hdr-left"><span class="repo-icon">📦</span>'
            f'<h2 class="repo-name">{esc(repo)}</h2></div>'
            f'<div class="repo-hdr-right">'
            f'<span class="rstat">Total <b>{total_r}</b></span>'
            f'{crit_html}{high_html}</div></div>'
            f'<div class="tab-bar">{"".join(tab_btns)}</div>'
            f'{"".join(tab_contents)}'
            f'</section>'
        )
    return "\n".join(out)

def render_summary_rows(repo_tag_rows, target_tags):
    rows = []
    for repo in sorted(repo_tag_rows.keys()):
        tag_dict = repo_tag_rows[repo]
        sc = defaultdict(int)
        total_r = 0
        tag_pills_html = []

        for tag in target_tags:
            cnt = len(tag_dict.get(tag, []))
            if cnt:
                tag_pills_html.append(tag_pill_html(tag) + f' <b style="font-size:11px">{cnt}</b>')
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
            f'<td class="tags-cell">{"  ".join(tag_pills_html)}</td>'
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

def render_repo_filter_opts(repo_tag_rows):
    return "\n".join(f'<option value="{r}">{r}</option>' for r in sorted(repo_tag_rows.keys()))

def render_tag_filter_opts(target_tags, tag_counts):
    return "\n".join(f'<option value="{t}">{t} ({tag_counts.get(t,0)})</option>' for t in target_tags if tag_counts.get(t))


# ──────────────────────────────────────────────────────────────────────────────
#  HTML TEMPLATE
# ──────────────────────────────────────────────────────────────────────────────
CSS = """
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
"""

JS = """
function showTab(evt, id) {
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
function applyFilters() {
  const sev  = document.getElementById('f-sev').value;
  const tag  = document.getElementById('f-tag').value;
  const repo = document.getElementById('f-repo').value;
  const q    = document.getElementById('f-q').value.toLowerCase().trim();
  let vis = 0;
  document.querySelectorAll('tr.fr').forEach(row => {
    const ok = (!sev  || row.dataset.sev  === sev)
            && (!tag  || row.dataset.tag  === tag)
            && (!repo || row.dataset.repo === repo)
            && (!q    || row.textContent.toLowerCase().includes(q));
    row.style.display = ok ? '' : 'none';
    if(ok) vis++;
  });
  const el = document.getElementById('vis-count');
  if(el) el.textContent = `Showing ${vis} findings`;
}
applyFilters();
"""

def build_html(
    title, account_id, regions, target_tags,
    repo_tag_rows, severity_counts, tag_counts, all_cve_ids, now_str
):
    total   = sum(len(r) for td in repo_tag_rows.values() for r in td.values())
    repos   = sorted(repo_tag_rows.keys())

    tag_pills_str = "  ".join(tag_pill_html(t) for t in target_tags if tag_counts.get(t))
    regions_str   = ", ".join(regions)
    tags_str      = " · ".join(target_tags)

    stat_cards = "".join([
        render_stat_card("Total Findings",  total,                              "#a78bfa"),
        render_stat_card("Critical",        severity_counts.get("CRITICAL",0),  "#ff4444"),
        render_stat_card("High",            severity_counts.get("HIGH",0),      "#ff8c00"),
        render_stat_card("Medium",          severity_counts.get("MEDIUM",0),    "#f5c518"),
        render_stat_card("Low",             severity_counts.get("LOW",0),       "#4caf50"),
        render_stat_card("Repositories",    len(repos),                         "#38bdf8"),
        render_stat_card("Unique CVEs",     len(all_cve_ids),                   "#f472b6"),
    ] + [
        render_stat_card(f'"{t}" tag', tag_counts.get(t, 0), "#a78bfa")
        for t in target_tags if tag_counts.get(t)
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
  <div class="hdr-top">
    <span class="hdr-icon">🛡️</span>
    <h1 class="hdr-title">{esc(title)}</h1>
  </div>
  <div class="hdr-sub">
    Container image vulnerability findings for tags: {tag_pills_str}
  </div>
  <div class="hdr-meta">
    <div class="hdr-meta-item">📅 Generated: <strong>{now_str}</strong></div>
    <div class="hdr-meta-item">🏢 Account: <strong>{account_id}</strong></div>
    <div class="hdr-meta-item">🌎 Regions: <strong>{regions_str}</strong></div>
    <div class="hdr-meta-item">📦 Repositories: <strong>{len(repos)}</strong></div>
    <div class="hdr-meta-item">🔍 Total Findings: <strong>{total}</strong></div>
    <div class="hdr-meta-item">🐛 Unique CVEs: <strong>{len(all_cve_ids)}</strong></div>
  </div>
</header>

<div class="stats-row">{stat_cards}</div>

<div class="sev-wrap">
  <div class="sev-wrap-title">Severity Distribution</div>
  {render_sev_bar(severity_counts, total)}
  <div class="sev-legend">{render_sev_legend(severity_counts)}</div>
</div>

<div class="filter-bar">
  <span class="fb-label">🔎 Filter:</span>
  <select class="fb-sel" id="f-sev" onchange="applyFilters()">
    <option value="">All Severities</option>
    <option>CRITICAL</option><option>HIGH</option>
    <option>MEDIUM</option><option>LOW</option><option>INFORMATIONAL</option>
  </select>
  <select class="fb-sel" id="f-tag" onchange="applyFilters()">
    <option value="">All Tags</option>
    {render_tag_filter_opts(target_tags, tag_counts)}
  </select>
  <select class="fb-sel" id="f-repo" onchange="applyFilters()">
    <option value="">All Repositories</option>
    {render_repo_filter_opts(repo_tag_rows)}
  </select>
  <input class="fb-inp" id="f-q" type="text"
    placeholder="Search CVE ID, package, description…" oninput="applyFilters()">
  <span class="fb-count" id="vis-count"></span>
</div>

<div class="toc-wrap">
  <div class="sec-title">📋 Repository Index</div>
  <div class="toc-grid">{render_toc(repo_tag_rows)}</div>
</div>

<div class="sum-wrap">
  <div class="sec-title">📊 Repository Summary</div>
  <div class="sum-tbl-wrap">
  <table class="sum-tbl">
    <thead>
      <tr>
        <th>Repository</th><th>Tags</th>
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
  {render_repo_sections(repo_tag_rows, target_tags)}
</div>

<footer class="footer">
  🛡️ AWS Inspector CVE Report &nbsp;|&nbsp; Account {account_id}
  &nbsp;|&nbsp; Tags: {esc(tags_str)} &nbsp;|&nbsp; Generated {now_str}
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
    print("  AWS Inspector CVE Report Generator")
    print("=" * 65)
    print(f"  Tags    : {args.tags}")
    print(f"  Regions : {args.regions}")
    print(f"  Output  : {args.output}")
    if args.profile:
        print(f"  Profile : {args.profile}")
    if args.cache_dir:
        print(f"  Cache   : {args.cache_dir}")
    print()

    # Resolve account
    print("Getting AWS account info...")
    account_id = get_account_id(args.profile)
    print(f"  Account ID: {account_id}")

    report_title = args.title or f"AWS Inspector CVE Report — Account {account_id}"

    # Fetch from all regions
    print("\nFetching findings from AWS Inspector...")
    all_raw = []
    for region in args.regions:
        findings = fetch_all_findings(
            region,
            profile=args.profile,
            cache_dir=args.cache_dir,
            no_cache=args.no_cache,
        )
        all_raw.extend(findings)

    if not all_raw:
        print("\n⚠️  No findings returned. Check your AWS credentials and regions.")
        sys.exit(1)

    # Process
    print("\nProcessing findings...")
    repo_tag_rows, severity_counts, tag_counts, all_cve_ids = process_findings(
        all_raw, args.tags, args.severity
    )

    total = sum(len(r) for td in repo_tag_rows.values() for r in td.values())
    repos = sorted(repo_tag_rows.keys())

    print(f"  Filtered findings : {total}")
    print(f"  Repositories      : {len(repos)}")
    print(f"  Tag breakdown     : {dict(tag_counts)}")
    print(f"  Severity          : {dict(severity_counts)}")
    print(f"  Unique CVEs       : {len(all_cve_ids)}")

    if total == 0:
        print(f"\n⚠️  No findings matched tags: {args.tags}")
        print("   Check that these tags exist in your ECR images.")
        sys.exit(0)

    # Build HTML
    print("\nGenerating HTML report...")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    html = build_html(
        report_title, account_id, args.regions, args.tags,
        repo_tag_rows, severity_counts, tag_counts, all_cve_ids, now_str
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
    print(f"      Repositories  : {len(repos)}")
    print(f"      Unique CVEs   : {len(all_cve_ids)}")
    print(f"{'='*65}")


if __name__ == "__main__":
    main()
