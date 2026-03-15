#!/usr/bin/env bash
# ============================================================
# JIRA REST API Functions
# Handles ticket creation and deduplication
# ============================================================

# Build authentication header based on configured method
_jira_auth_header() {
    if [[ -n "${JIRA_PAT:-}" ]]; then
        # Personal Access Token (for SSO environments)
        echo "Authorization: Bearer ${JIRA_PAT}"
    elif [[ -n "${JIRA_TOKEN:-}" ]]; then
        # API Token (Cloud JIRA / Basic Auth)
        local encoded
        encoded=$(echo -n "${JIRA_USER}:${JIRA_TOKEN}" | base64)
        echo "Authorization: Basic ${encoded}"
    elif [[ -n "${JIRA_PASS:-}" ]]; then
        # Service account password
        local encoded
        encoded=$(echo -n "${JIRA_USER}:${JIRA_PASS}" | base64)
        echo "Authorization: Basic ${encoded}"
    else
        log "ERROR" "No JIRA authentication method configured"
        return 1
    fi
}

# Check if a JIRA ticket already exists for a given CVE and image
# Uses JQL query with reporter filter for deduplication
ticket_exists() {
    local cve_id="$1"
    local image="$2"

    # JQL: find tickets created by the trivy reporter that match this CVE
    # Using reporter = 'trivy' ensures we only match auto-created tickets
    local jql="reporter = '${JIRA_USER:-trivy}' AND project = '${JIRA_PROJECT}' AND summary ~ '${cve_id}' AND status != 'Done'"

    local response
    response=$(curl -sf \
        -H "$(_jira_auth_header)" \
        -H "Content-Type: application/json" \
        --data-urlencode "jql=${jql}" \
        "${JIRA_URL}/rest/api/2/search?maxResults=1&fields=key" 2>/dev/null)

    local total
    total=$(echo "${response}" | jq -r '.total // 0')

    [[ "${total}" -gt 0 ]]
}

# Create a JIRA ticket for a vulnerability
create_ticket() {
    local vuln_json="$1"
    local image="$2"

    # Extract fields from vulnerability JSON
    local cve_id pkg_name severity installed_version fixed_version title description primary_url
    cve_id=$(echo "${vuln_json}" | jq -r '.VulnerabilityID')
    pkg_name=$(echo "${vuln_json}" | jq -r '.PkgName')
    severity=$(echo "${vuln_json}" | jq -r '.Severity')
    installed_version=$(echo "${vuln_json}" | jq -r '.InstalledVersion')
    fixed_version=$(echo "${vuln_json}" | jq -r '.FixedVersion')
    title=$(echo "${vuln_json}" | jq -r '.Title')
    description=$(echo "${vuln_json}" | jq -r '.Description')
    primary_url=$(echo "${vuln_json}" | jq -r '.PrimaryURL')

    # Map Trivy severity to JIRA priority
    local priority
    case "${severity}" in
        CRITICAL) priority="Highest" ;;
        HIGH)     priority="High" ;;
        MEDIUM)   priority="Medium" ;;
        LOW)      priority="Low" ;;
        *)        priority="Low" ;;
    esac

    # Build JIRA description with vulnerability details
    local jira_description
    jira_description=$(cat <<EOF
h3. Vulnerability Details

||Field||Value||
|CVE|[${cve_id}|${primary_url}]|
|Severity|${severity}|
|Package|${pkg_name}|
|Installed Version|${installed_version}|
|Fixed Version|${fixed_version}|
|Image|${image}|

h3. Description

${title}

${description}

h3. Remediation

Update *${pkg_name}* from version *${installed_version}* to *${fixed_version}* or later.

----
_This ticket was automatically created by the Trivy vulnerability scanner._
EOF
    )

    # Create the ticket
    local payload
    payload=$(jq -n \
        --arg project "${JIRA_PROJECT}" \
        --arg summary "[Trivy] ${cve_id} in ${pkg_name} (${image##*/})" \
        --arg description "${jira_description}" \
        --arg priority "${priority}" \
        '{
            fields: {
                project: { key: $project },
                summary: $summary,
                description: $description,
                issuetype: { name: "Bug" },
                priority: { name: $priority },
                labels: ["trivy", "vulnerability", "container-security"]
            }
        }')

    local response
    response=$(curl -sf -X POST \
        -H "$(_jira_auth_header)" \
        -H "Content-Type: application/json" \
        -d "${payload}" \
        "${JIRA_URL}/rest/api/2/issue" 2>/dev/null)

    local ticket_key
    ticket_key=$(echo "${response}" | jq -r '.key // empty')

    if [[ -n "${ticket_key}" ]]; then
        log "INFO" "Created: ${ticket_key} — ${cve_id} in ${pkg_name}"
        return 0
    else
        log "ERROR" "Failed to create ticket: $(echo "${response}" | jq -r '.errors // .errorMessages // "Unknown error"')"
        return 1
    fi
}
