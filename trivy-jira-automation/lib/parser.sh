#!/usr/bin/env bash
# ============================================================
# Trivy JSON Result Parser
# Parses scan output and filters by severity
# ============================================================

# Parse vulnerabilities from Trivy JSON output
# Filters by severity threshold and unfixed status
parse_vulnerabilities() {
    local scan_json="$1"
    local severity_threshold="${2:-HIGH}"
    local skip_unfixed="${3:-true}"

    # Map severity to numeric for comparison
    local -A severity_map=([CRITICAL]=4 [HIGH]=3 [MEDIUM]=2 [LOW]=1 [UNKNOWN]=0)
    local threshold_num="${severity_map[$severity_threshold]:-3}"

    # Extract vulnerabilities from Trivy JSON output
    # Trivy output structure: .Results[].Vulnerabilities[]
    echo "${scan_json}" | jq -c --argjson threshold "${threshold_num}" --arg skip_unfixed "${skip_unfixed}" '
        # Map severity strings to numbers
        def severity_num:
            if . == "CRITICAL" then 4
            elif . == "HIGH" then 3
            elif . == "MEDIUM" then 2
            elif . == "LOW" then 1
            else 0 end;

        [
            .Results[]? |
            .Target as $target |
            .Vulnerabilities[]? |
            select(.Severity | severity_num >= $threshold) |
            # Skip unfixed if configured
            if $skip_unfixed == "true" then
                select(.FixedVersion != null and .FixedVersion != "")
            else
                .
            end |
            {
                VulnerabilityID: .VulnerabilityID,
                PkgName: .PkgName,
                InstalledVersion: .InstalledVersion,
                FixedVersion: (.FixedVersion // "N/A"),
                Severity: .Severity,
                Title: (.Title // "No title"),
                Description: (.Description // "No description")[:500],
                PrimaryURL: (.PrimaryURL // ""),
                CVSS: (.CVSS // {}),
                Target: $target
            }
        ]
    '
}

# Extract a summary from scan results for logging
summarize_scan() {
    local scan_json="$1"

    echo "${scan_json}" | jq -r '
        .Results[]? |
        .Target as $target |
        .Vulnerabilities // [] |
        group_by(.Severity) |
        map({
            severity: .[0].Severity,
            count: length
        }) |
        .[] |
        "\($target): \(.count) \(.severity)"
    '
}
