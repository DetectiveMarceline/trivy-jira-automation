# Trivy → JIRA Vulnerability Automation

Automated pipeline that scans container images in a **Harbor** registry using **Trivy**, parses the scan results, and creates **JIRA** tickets for discovered vulnerabilities — with built-in deduplication to avoid duplicate issues.

## Architecture

```
┌──────────┐     ┌──────────┐     ┌──────────────┐     ┌──────────┐
│  Harbor   │────▶│  Trivy   │────▶│  JSON Parser │────▶│   JIRA   │
│ Registry  │     │ Scanner  │     │  & Filter    │     │  Tickets │
└──────────┘     └──────────┘     └──────────────┘     └──────────┘
     │                                    │
     │                                    ├── Severity filtering
     ├── Image discovery                  ├── Stable image filtering
     └── Tag filtering                    └── JQL deduplication
```

## Features

- **Automated image discovery** from Harbor API — scans all repositories and tags
- **Severity-based filtering** — configure minimum severity threshold (CRITICAL, HIGH, MEDIUM, LOW)
- **Stable image filtering** — skip development, snapshot, and non-release tags to reduce noise
- **JIRA integration via REST API** — automatically creates tickets with vulnerability details
- **Deduplication** — checks existing JIRA tickets via JQL before creating new ones (uses `reporter = 'trivy'` filter)
- **Offline support** — can work with manually staged Trivy DB files for air-gapped environments
- **Configurable** — all parameters externalized to a config file

## Prerequisites

- [Trivy](https://github.com/aquasecurity/trivy) v0.60+ installed
- Access to a Harbor registry (v2 API)
- JIRA instance with REST API access
- `jq` and `curl` installed
- Bash 4.0+

## Configuration

Copy the sample config and fill in your values:

```bash
cp config.env.example config.env
```

```bash
# config.env
HARBOR_URL="https://harbor.example.com"
HARBOR_USER="scanner-account"
HARBOR_PASS="your-password"

JIRA_URL="https://jira.example.com"
JIRA_USER="trivy"
JIRA_TOKEN="your-api-token"
JIRA_PROJECT="SEC"

SEVERITY_THRESHOLD="HIGH"           # Minimum severity to report
SKIP_UNFIXED="true"                 # Skip vulnerabilities with no fix available
STABLE_ONLY="true"                  # Only scan stable/release tags
STABLE_PATTERN="^v?[0-9]+\.[0-9]+" # Regex pattern for stable image tags
```

## Usage

```bash
# Scan all images and create JIRA tickets
./scan.sh

# Scan a specific project
./scan.sh --project my-project

# Scan a specific image
./scan.sh --image my-project/my-app:v1.2.3

# Dry run — show what tickets would be created without creating them
./scan.sh --dry-run

# Use offline Trivy database
./scan.sh --offline --db-path /path/to/trivy-db
```

## How It Works

1. **Discover images** — queries Harbor API to list all repositories and their tags
2. **Filter tags** — applies stable image regex pattern to skip dev/snapshot builds
3. **Scan with Trivy** — runs `trivy image --format json` against each image
4. **Parse results** — extracts vulnerabilities, filters by severity threshold
5. **Check JIRA** — queries existing tickets via JQL (`reporter = 'trivy' AND summary ~ 'CVE-XXXX-XXXXX'`)
6. **Create tickets** — creates new JIRA issues for vulnerabilities not already tracked

## JIRA Ticket Format

Each created ticket includes:

| Field       | Content                                           |
|-------------|---------------------------------------------------|
| Summary     | `[Trivy] CVE-XXXX-XXXXX in package-name (IMAGE)`  |
| Description | CVE details, affected package, fixed version, CVSS score, references |
| Priority    | Mapped from Trivy severity (Critical→Highest, High→High, etc.) |
| Labels      | `trivy`, `vulnerability`, `container-security`     |
| Reporter    | `trivy` (service account)                          |

## JIRA Authentication

The script supports multiple authentication methods:

| Method | Config | Use Case |
|--------|--------|----------|
| Basic Auth | `JIRA_USER` + `JIRA_TOKEN` | Cloud JIRA, test instances |
| Personal Access Token | `JIRA_PAT` | On-prem JIRA with SSO |
| Service Account | `JIRA_USER` + `JIRA_PASS` | Local service accounts bypassing SSO |

> **Note:** If your JIRA instance enforces SSO, Basic Auth won't work. Use a Personal Access Token or a local service account instead.

## Offline / Air-Gapped Usage

For servers without internet access:

```bash
# On a machine with internet — download the Trivy DB
trivy image --download-db-only
cp -r ~/.cache/trivy/db /transfer/trivy-db/

# On the air-gapped server
./scan.sh --offline --db-path /transfer/trivy-db
```

## Trivy Version Compatibility

This script has been tested with Trivy v0.59 through v0.69. Notable changes across versions:

| Version | Breaking Change | Adaptation |
|---------|----------------|------------|
| v0.60+  | `--disable-node-collector` flag behavior changed | Updated compliance scan flags |
| v0.68+  | JSON output schema changes for K8s compliance | Updated parser to handle new schema |

## Project Structure

```
.
├── scan.sh                  # Main entry point
├── config.env.example       # Sample configuration
├── lib/
│   ├── harbor.sh            # Harbor API functions (list repos, tags)
│   ├── scanner.sh           # Trivy scan wrapper
│   ├── parser.sh            # JSON result parser and severity filter
│   ├── jira.sh              # JIRA REST API functions (search, create)
│   └── filters.sh           # Image tag filtering logic
└── README.md
```

## License

MIT
