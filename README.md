# AWS Inspector CVE Report Generator

A zero-dependency, single-file CLI tool that fetches **all** AWS Inspector findings for ECR container images and generates a beautiful, self-contained HTML CVE report.

## ✨ Features

- 🔍 Scans **multiple AWS regions** in one run
- 🏷️ Filters by any **image tag(s)** (`prod`, `prod-v2`, `prodv2`, etc.)
- 📄 Generates a **fully self-contained HTML** report (one file, no internet needed)
- 💾 **Page caching** — skip re-fetching on repeated runs
- 🔎 **Live filters** in the report (by severity, tag, repo, CVE ID)
- 🌙 Premium dark UI with severity color coding, CVSS scores, package details
- 🖨️ Print-friendly layout

## Requirements

- Python 3.8+
- AWS CLI v2 configured with appropriate permissions
- IAM permissions: `inspector2:ListFindings`, `sts:GetCallerIdentity`

## Git checks

This repository includes a version-controlled pre-commit hook that runs:

- `gitleaks` against staged changes to prevent secrets from being committed
- `git diff --cached --check` for whitespace errors
- `python3 -m py_compile` for staged Python files

Enable it once after cloning:

```bash
git config core.hooksPath .githooks
```

The same checks are also described in `.pre-commit-config.yaml` for environments
that use the `pre-commit` tool.

## Quick Start

```bash
# Basic run — uses default tags (prod, prod-v2, prodv2) and regions (us-east-1, us-west-2)
python3 inspector_cve_report.py

# Specify tags
python3 inspector_cve_report.py --tags prod prod-v2 prodv2

# Single region
python3 inspector_cve_report.py --regions us-east-1

# Multiple regions
python3 inspector_cve_report.py --regions us-east-1 us-west-2 eu-west-1

# Use a specific AWS CLI profile
python3 inspector_cve_report.py --profile production

# Custom output file
python3 inspector_cve_report.py --output /tmp/my_report.html

# Cache pages (fast re-runs, avoids re-fetching from AWS)
python3 inspector_cve_report.py --cache-dir ./cache

# Re-fetch everything ignoring cache
python3 inspector_cve_report.py --cache-dir ./cache --no-cache

# Only show Critical and High findings
python3 inspector_cve_report.py --severity CRITICAL HIGH

# Findings last updated on a specific UTC date
python3 inspector_cve_report.py --date 2026-12-15

# Custom report title
python3 inspector_cve_report.py --title "MyApp Production CVE Report Q4 2026"

# Full example
python3 inspector_cve_report.py \
  --tags prod prod-v2 prodv2 \
  --regions us-east-1 us-west-2 \
  --profile myprofile \
  --cache-dir ./cache \
  --output reports/cve_$(date +%Y%m%d).html \
  --title "TRES Production CVE Report"
```

## CLI Options

| Option | Default | Description |
|--------|---------|-------------|
| `--tags` | `prod prod-v2 prodv2` | Image tags to filter |
| `--regions` | `us-east-1 us-west-2` | AWS regions to scan |
| `--profile` | (default profile) | AWS CLI profile name |
| `--output` | `cve_report.html` | Output HTML file path |
| `--cache-dir` | (no cache) | Directory to cache fetched pages |
| `--no-cache` | false | Ignore cached pages, re-fetch |
| `--severity` | (all) | Filter by severity level(s) |
| `--title` | (auto) | Custom report title |
| `--date YYYY-MM-DD` | (all dates) | Only include findings last updated on that UTC date |

`--date` filters on AWS Inspector's `updatedAt` date, and the report displays
the finding's status returned by AWS Inspector. Inspector's findings API returns
the current status, not a historical status snapshot, so this cannot guarantee
what the status was on that date if the finding changed afterward.

## EC2 Instance Report

Use the separate `inspector_instance_cve_report.py` script to report findings
for one or more EC2 instance IDs:

```bash
python3 inspector_instance_cve_report.py \
  --instance-ids i-0123456789abcdef0 i-abcdef0123456789

# Optional: show each finding's status as of this UTC date
python3 inspector_instance_cve_report.py \
  --instance-ids i-0123456789abcdef0 i-abcdef0123456789 \
  --date 2026-12-15 \
  --regions us-west-2 \
  --profile production
```

You can also set these values near the top of
`inspector_instance_cve_report.py` and run it without those command-line
options:

```python
INSTANCE_IDS = ["i-0123456789abcdef0", "i-abcdef0123456789"]
REPORT_DATE = None  # Or "2026-12-15" to filter by date
```

Leave `REPORT_DATE = None` to report current active findings only; resolved
(`CLOSED`) and suppressed findings are excluded. Command-line values override
the script-level settings.

Without `--date`, the instance report shows only findings whose current status
is `ACTIVE`. With
`--date`, it uses Security Hub CSPM's `GetFindingHistory` API to reconstruct the
Inspector finding status at the end of that UTC date. This requires Security Hub
CSPM to have received the Inspector findings and the AWS identity to have
`securityhub:GetFindingHistory` permission. If a finding's history cannot be
retrieved, its status is marked `HISTORY UNAVAILABLE`. Findings first observed
after the selected date are excluded.

The script uses the same AWS permissions, caching, severity, minimum-score,
output, and report-title options as the ECR script.

## Report Features

The generated HTML report includes:

- **Header** with account ID, region, generation timestamp
- **Stats cards** — total findings, per-severity counts, per-tag counts
- **Severity distribution bar** (visual breakdown)
- **Live filter bar** (sticky, filter by severity / tag / repo / search)
- **Repository index** (clickable TOC)
- **Repository summary table** (per-repo breakdown with severity columns)
- **Per-repository sections** with tabs per tag, each showing:
  - CVE ID
  - Severity badge + CVSS score
  - Vulnerable package name, version, fixed version
  - Full description
  - Remediation guidance
  - First seen date
  - Image digest
  - Platform
  - AWS Region

## IAM Policy

Minimum IAM policy required:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "inspector2:ListFindings",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

For historical EC2 reports using `--date`, also grant
`securityhub:GetFindingHistory`.

## Output File

The report is a **single self-contained `.html` file** — no external dependencies, no internet required to view it. You can share it via email, Slack, or store it in S3.

## Tips

### Speed up repeated runs with caching

```bash
# First run: fetches from AWS and caches pages
python3 inspector_cve_report.py --cache-dir ./cache

# Subsequent runs: uses cached data (instant)
python3 inspector_cve_report.py --cache-dir ./cache

# Force refresh
python3 inspector_cve_report.py --cache-dir ./cache --no-cache
```

### Automate weekly reports

```bash
# Add to cron (every Monday 9am)
0 9 * * 1 cd /path/to/tool && python3 inspector_cve_report.py \
  --output /reports/cve_$(date +\%Y\%m\%d).html \
  --cache-dir ./cache --no-cache
```

### Different accounts / environments

```bash
# Production account
python3 inspector_cve_report.py --profile prod --tags prod prod-v2 --output prod_report.html

# Staging account
python3 inspector_cve_report.py --profile staging --tags staging --output staging_report.html
```
