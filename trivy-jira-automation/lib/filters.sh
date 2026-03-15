#!/usr/bin/env bash
# ============================================================
# Image Tag Filters
# Filters image tags to scan only stable/release versions
# ============================================================

# Filter image list to only include stable tags
# Removes dev, snapshot, latest, test, alpha, beta, rc tags
filter_stable_tags() {
    local images=("$@")
    local stable_pattern="${STABLE_PATTERN:-^v?[0-9]+\.[0-9]+}"
    local exclude_pattern="${EXCLUDE_PATTERN:-(dev|snapshot|latest|test|alpha|beta|rc)}"

    for image in "${images[@]}"; do
        local tag="${image##*:}"

        # Skip if tag matches exclude pattern
        if [[ "${tag}" =~ ${exclude_pattern} ]]; then
            log "DEBUG" "Skipping excluded tag: ${image}"
            continue
        fi

        # Include if tag matches stable pattern
        if [[ "${tag}" =~ ${stable_pattern} ]]; then
            echo "${image}"
        else
            log "DEBUG" "Skipping non-stable tag: ${image}"
        fi
    done
}

# Check if a specific tag should be scanned
is_scannable_tag() {
    local tag="$1"
    local stable_pattern="${STABLE_PATTERN:-^v?[0-9]+\.[0-9]+}"
    local exclude_pattern="${EXCLUDE_PATTERN:-(dev|snapshot|latest|test|alpha|beta|rc)}"

    # Reject excluded patterns
    if [[ "${tag}" =~ ${exclude_pattern} ]]; then
        return 1
    fi

    # Accept stable patterns
    if [[ "${tag}" =~ ${stable_pattern} ]]; then
        return 0
    fi

    return 1
}
