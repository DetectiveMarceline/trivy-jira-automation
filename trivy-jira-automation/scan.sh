#!/usr/bin/env bash
# ============================================================
# Trivy → JIRA Vulnerability Automation
# Scans Harbor container images and creates JIRA tickets
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source configuration and libraries
source "${SCRIPT_DIR}/config.env"
source "${SCRIPT_DIR}/lib/harbor.sh"
source "${SCRIPT_DIR}/lib/scanner.sh"
source "${SCRIPT_DIR}/lib/parser.sh"
source "${SCRIPT_DIR}/lib/jira.sh"
source "${SCRIPT_DIR}/lib/filters.sh"

# ── Defaults ──
PROJECT_FILTER=""
IMAGE_FILTER=""
DRY_RUN="${DRY_RUN:-false}"
OFFLINE_MODE="${OFFLINE_MODE:-false}"
OFFLINE_DB_PATH="${OFFLINE_DB_PATH:-}"

# ── Usage ──
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
    --project NAME      Scan only a specific Harbor project
    --image IMAGE:TAG   Scan a specific image
    --dry-run           Preview tickets without creating them
    --offline           Use offline Trivy database
    --db-path PATH      Path to offline Trivy DB directory
    -h, --help          Show this help message

Examples:
    $(basename "$0")                              # Scan all images
    $(basename "$0") --project my-project         # Scan specific project
    $(basename "$0") --image my-project/app:v1.0  # Scan specific image
    $(basename "$0") --dry-run                    # Preview mode
EOF
    exit 0
}

# ── Parse Arguments ──
while [[ $# -gt 0 ]]; do
    case "$1" in
        --project)   PROJECT_FILTER="$2"; shift 2 ;;
        --image)     IMAGE_FILTER="$2"; shift 2 ;;
        --dry-run)   DRY_RUN="true"; shift ;;
        --offline)   OFFLINE_MODE="true"; shift ;;
        --db-path)   OFFLINE_DB_PATH="$2"; shift 2 ;;
        -h|--help)   usage ;;
        *)           log "ERROR" "Unknown option: $1"; usage ;;
    esac
done

# ── Logging ──
log() {
    local level="$1"
    local message="$2"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    # Check log level threshold
    declare -A levels=([DEBUG]=0 [INFO]=1 [WARN]=2 [ERROR]=3)
    [[ ${levels[$level]:-0} -ge ${levels[$LOG_LEVEL]:-1} ]] || return 0

    echo "[${timestamp}] [${level}] ${message}" | tee -a "${LOG_FILE:-/dev/null}"
}

# ── Validate Prerequisites ──
validate_prerequisites() {
    log "INFO" "Validating prerequisites..."

    # Check Trivy
    if ! command -v "${TRIVY_BIN:-trivy}" &>/dev/null; then
        log "ERROR" "Trivy not found at ${TRIVY_BIN:-trivy}"
        exit 1
    fi

    local trivy_version
    trivy_version=$("${TRIVY_BIN:-trivy}" version --format json 2>/dev/null | jq -r '.Version // empty')
    log "INFO" "Trivy version: ${trivy_version:-unknown}"

    # Check jq
    if ! command -v jq &>/dev/null; then
        log "ERROR" "jq is required but not installed"
        exit 1
    fi

    # Check connectivity
    if [[ "${OFFLINE_MODE}" != "true" ]]; then
        if ! curl -sf --connect-timeout 5 "${HARBOR_URL}/api/${HARBOR_API_VERSION}/health" &>/dev/null; then
            log "WARN" "Harbor health check failed — continuing anyway"
        fi
    fi

    log "INFO" "Prerequisites validated"
}

# ── Main ──
main() {
    log "INFO" "========================================="
    log "INFO" "Trivy-JIRA Scan Starting"
    log "INFO" "========================================="

    [[ "${DRY_RUN}" == "true" ]] && log "WARN" "DRY RUN MODE — no tickets will be created"

    validate_prerequisites

    # Configure Trivy for offline mode if needed
    if [[ "${OFFLINE_MODE}" == "true" ]]; then
        configure_offline_mode "${OFFLINE_DB_PATH}"
    fi

    # Discover images to scan
    local images=()
    if [[ -n "${IMAGE_FILTER}" ]]; then
        images+=("${IMAGE_FILTER}")
        log "INFO" "Scanning single image: ${IMAGE_FILTER}"
    else
        log "INFO" "Discovering images from Harbor..."
        mapfile -t images < <(discover_images "${PROJECT_FILTER}")
        log "INFO" "Found ${#images[@]} images before filtering"

        # Apply tag filters
        if [[ "${STABLE_ONLY}" == "true" ]]; then
            mapfile -t images < <(filter_stable_tags "${images[@]}")
            log "INFO" "${#images[@]} images remaining after stable filter"
        fi
    fi

    if [[ ${#images[@]} -eq 0 ]]; then
        log "WARN" "No images to scan — exiting"
        exit 0
    fi

    # Scan each image
    local total_vulns=0
    local total_tickets=0
    local scan_failures=0

    for image in "${images[@]}"; do
        log "INFO" "Scanning: ${image}"

        # Run Trivy scan
        local scan_result
        if ! scan_result=$(scan_image "${image}"); then
            log "ERROR" "Scan failed for ${image}"
            ((scan_failures++))
            continue
        fi

        # Parse vulnerabilities
        local vulns
        vulns=$(parse_vulnerabilities "${scan_result}" "${SEVERITY_THRESHOLD}" "${SKIP_UNFIXED}")
        local vuln_count
        vuln_count=$(echo "${vulns}" | jq -r 'length')

        if [[ "${vuln_count}" -eq 0 ]]; then
            log "INFO" "No vulnerabilities above threshold for ${image}"
            continue
        fi

        log "INFO" "Found ${vuln_count} vulnerabilities in ${image}"
        ((total_vulns += vuln_count))

        # Process each vulnerability
        echo "${vulns}" | jq -c '.[]' | while read -r vuln; do
            local cve_id
            cve_id=$(echo "${vuln}" | jq -r '.VulnerabilityID')
            local pkg_name
            pkg_name=$(echo "${vuln}" | jq -r '.PkgName')

            # Check for existing JIRA ticket
            if ticket_exists "${cve_id}" "${image}"; then
                log "DEBUG" "Ticket already exists for ${cve_id} in ${image} — skipping"
                continue
            fi

            # Create JIRA ticket
            if [[ "${DRY_RUN}" == "true" ]]; then
                log "INFO" "[DRY RUN] Would create ticket: ${cve_id} in ${pkg_name} (${image})"
            else
                if create_ticket "${vuln}" "${image}"; then
                    log "INFO" "Created ticket for ${cve_id} in ${pkg_name}"
                    ((total_tickets++))
                else
                    log "ERROR" "Failed to create ticket for ${cve_id}"
                fi
            fi
        done
    done

    # Summary
    log "INFO" "========================================="
    log "INFO" "Scan Complete"
    log "INFO" "Images scanned: ${#images[@]}"
    log "INFO" "Scan failures: ${scan_failures}"
    log "INFO" "Vulnerabilities found: ${total_vulns}"
    log "INFO" "Tickets created: ${total_tickets}"
    log "INFO" "========================================="
}

main "$@"
