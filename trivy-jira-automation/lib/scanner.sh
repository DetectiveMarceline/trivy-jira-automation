#!/usr/bin/env bash
# ============================================================
# Trivy Scanner Wrapper
# Handles scanning logic and offline mode configuration
# ============================================================

# Configure Trivy for offline/air-gapped environments
configure_offline_mode() {
    local db_path="${1:-}"

    if [[ -z "${db_path}" ]]; then
        log "ERROR" "Offline mode requires --db-path"
        exit 1
    fi

    if [[ ! -d "${db_path}" ]]; then
        log "ERROR" "Trivy DB directory not found: ${db_path}"
        exit 1
    fi

    # Copy DB to Trivy cache directory
    mkdir -p "${TRIVY_CACHE_DIR}/db"
    cp -r "${db_path}"/* "${TRIVY_CACHE_DIR}/db/"

    log "INFO" "Offline Trivy DB loaded from ${db_path}"
}

# Scan a single container image with Trivy
# Returns: JSON scan results on stdout
scan_image() {
    local image="$1"
    local trivy_cmd="${TRIVY_BIN:-trivy}"

    local args=(
        "image"
        "--format" "json"
        "--timeout" "${TIMEOUT:-600}s"
        "--severity" "${SEVERITY_THRESHOLD:-HIGH},CRITICAL"
    )

    # Skip unfixed vulnerabilities if configured
    if [[ "${SKIP_UNFIXED}" == "true" ]]; then
        args+=("--ignore-unfixed")
    fi

    # Offline mode flags
    if [[ "${OFFLINE_MODE}" == "true" ]]; then
        args+=("--skip-db-update" "--skip-java-db-update" "--offline-scan")
    fi

    args+=("${image}")

    # Execute scan
    local output
    if output=$("${trivy_cmd}" "${args[@]}" 2>/dev/null); then
        echo "${output}"
        return 0
    else
        return 1
    fi
}

# Run Kubernetes compliance scan
# Used for CIS benchmark scanning on cluster nodes
scan_k8s_compliance() {
    local trivy_cmd="${TRIVY_BIN:-trivy}"
    local report_type="${1:-all}"

    local args=(
        "kubernetes"
        "--format" "json"
        "--compliance" "k8s-cis"
        "--timeout" "${TIMEOUT:-600}s"
    )

    # Note: --disable-node-collector flag behavior changed in v0.60+
    # In older versions it was --skip-node-collector
    local trivy_version
    trivy_version=$("${trivy_cmd}" version --format json 2>/dev/null | jq -r '.Version // "0.0.0"')

    # Compare versions for flag compatibility
    if version_gte "${trivy_version}" "0.60.0"; then
        args+=("--disable-node-collector")
    else
        args+=("--skip-node-collector")
    fi

    local output
    if output=$("${trivy_cmd}" "${args[@]}" 2>/dev/null); then
        echo "${output}"
        return 0
    else
        return 1
    fi
}

# Simple version comparison (is $1 >= $2?)
version_gte() {
    local v1="$1" v2="$2"
    [[ "$(printf '%s\n' "$v2" "$v1" | sort -V | head -n1)" == "$v2" ]]
}
