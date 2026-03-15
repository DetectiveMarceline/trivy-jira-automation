#!/usr/bin/env bash
# ============================================================
# Harbor API Functions
# Handles image discovery from Harbor registry
# ============================================================

# List all projects (or filter by name)
list_projects() {
    local filter="${1:-}"
    local endpoint="${HARBOR_URL}/api/${HARBOR_API_VERSION}/projects"

    if [[ -n "${filter}" ]]; then
        endpoint="${endpoint}?name=${filter}"
    fi

    curl -sf -u "${HARBOR_USER}:${HARBOR_PASS}" \
        -H "Content-Type: application/json" \
        "${endpoint}" | jq -r '.[].name'
}

# List all repositories in a project
list_repositories() {
    local project="$1"

    curl -sf -u "${HARBOR_USER}:${HARBOR_PASS}" \
        -H "Content-Type: application/json" \
        "${HARBOR_URL}/api/${HARBOR_API_VERSION}/projects/${project}/repositories" \
        | jq -r '.[].name'
}

# List all tags for a repository
list_tags() {
    local repository="$1"
    # URL-encode the repository name (replace / with %2F)
    local encoded_repo="${repository//\//%2F}"

    curl -sf -u "${HARBOR_USER}:${HARBOR_PASS}" \
        -H "Content-Type: application/json" \
        "${HARBOR_URL}/api/${HARBOR_API_VERSION}/projects/${encoded_repo}/repositories/artifacts" \
        | jq -r '.[].tags[]?.name // empty'
}

# Discover all scannable images
# Returns: list of full image references (harbor.example.com/project/repo:tag)
discover_images() {
    local project_filter="${1:-}"

    local projects
    mapfile -t projects < <(list_projects "${project_filter}")

    for project in "${projects[@]}"; do
        local repos
        mapfile -t repos < <(list_repositories "${project}")

        for repo in "${repos[@]}"; do
            local tags
            mapfile -t tags < <(list_tags "${repo}")

            for tag in "${tags[@]}"; do
                # Output full image reference
                echo "${HARBOR_URL#https://}/${repo}:${tag}"
            done
        done
    done
}
