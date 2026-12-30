#!/usr/bin/env bash
# Optional manual GitHub smoke-test PREFLIGHT (never run in CI).
#
# Verifies that a user-supplied PRIVATE GitHub repository is reachable with the
# supplied fine-grained PAT (contents read/write). It makes read-only API calls
# and never uploads data. Full manual sync steps are in docs/REMOTES.md.
#
# Required env:
#   PASSWDCASK_GH_OWNER=your-account
#   PASSWDCASK_GH_REPO=your-private-repo
#   PASSWDCASK_GH_TOKEN=github_pat_...   (fine-grained, Contents read/write)
# Optional env:
#   PASSWDCASK_GH_BRANCH=main
#   PASSWDCASK_GH_API_BASE=https://api.github.com   (or GHE /api/v3 base)
#   PASSWDCASK_GH_PATH=vaults/<vault_id>.cblob
set -euo pipefail

: "${PASSWDCASK_GH_OWNER:?set PASSWDCASK_GH_OWNER to your repo owner}"
: "${PASSWDCASK_GH_REPO:?set PASSWDCASK_GH_REPO to your PRIVATE repo name}"
: "${PASSWDCASK_GH_TOKEN:?set PASSWDCASK_GH_TOKEN to your fine-grained PAT}"
API_BASE="${PASSWDCASK_GH_API_BASE:-https://api.github.com}"
API_BASE="${API_BASE%/}"
BRANCH="${PASSWDCASK_GH_BRANCH:-main}"
PATH_TEMPLATE="${PASSWDCASK_GH_PATH:-vaults/<vault_id>.cblob}"

if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required" >&2
    exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required" >&2
    exit 1
fi

# Never echo the token. Header is passed via stdin config to avoid argv exposure.
auth_header() {
    printf 'header = "Authorization: Bearer %s"\n' "$PASSWDCASK_GH_TOKEN"
}

TMP_ERR="$(mktemp -t passwdcask_gh_err)"
trap 'rm -f "$TMP_ERR"' EXIT

curl_cfg="$(auth_header)"
resp="$(printf '%s\n' "$curl_cfg" | curl -sS --config - \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -w '\n%{http_code}' \
    "${API_BASE}/repos/${PASSWDCASK_GH_OWNER}/${PASSWDCASK_GH_REPO}" 2>"$TMP_ERR")" || {
    echo "GitHub API request failed (network/proxy error)" >&2
    exit 1
}
body="$(printf '%s' "$resp" | sed '$d')"
code="$(printf '%s' "$resp" | tail -n1)"

case "$code" in
    200) ;;
    401|403)
        echo "GitHub API rejected the token (HTTP $code). Check token validity and repo access." >&2
        exit 2
        ;;
    404)
        echo "Repository not found (HTTP 404). Check owner/repo or token repository access." >&2
        exit 2
        ;;
    *)
        echo "Unexpected GitHub API status HTTP $code." >&2
        exit 2
        ;;
esac

private="$(printf '%s' "$body" | jq -r '.private // false')"
if [ "$private" != "true" ]; then
    echo "REFUSING: repository ${PASSWDCASK_GH_OWNER}/${PASSWDCASK_GH_REPO} is not private." >&2
    echo "Only .cblob ciphertext may ever be stored, and the repo MUST be private." >&2
    exit 3
fi

can_push="$(printf '%s' "$body" | jq -r '.permissions.push // empty')"
contents_ok="$(printf '%s' "$body" | jq -r '.permissions.pull // empty')"
echo "OK: ${PASSWDCASK_GH_OWNER}/${PASSWDCASK_GH_REPO} is private and reachable (branch=${BRANCH})."
if [ -n "$can_push" ]; then
    echo "Repo-level push permission: ${can_push} (fine-grained PAT contents permissions may be narrower; verify write in manual sync)."
fi
if [ -n "$contents_ok" ]; then
    echo "Repo-level pull permission: ${contents_ok}."
fi

# Branch/tree readability check (read-only).
ref_code="$(printf '%s\n' "$curl_cfg" | curl -sS --config - -o /dev/null -w '%{http_code}' \
    -H "Accept: application/vnd.github+json" \
    "${API_BASE}/repos/${PASSWDCASK_GH_OWNER}/${PASSWDCASK_GH_REPO}/git/ref/heads/${BRANCH}" 2>/dev/null || true)"
if [ "$ref_code" = "200" ]; then
    echo "OK: branch '${BRANCH}' exists."
else
    echo "WARN: branch '${BRANCH}' not readable (HTTP ${ref_code:-?}); create it or set PASSWDCASK_GH_BRANCH." >&2
fi

cat <<MSG

Manual smoke steps (see docs/REMOTES.md for full details):
1. Keep this repository PRIVATE; only .cblob ciphertext is ever written.
2. Configure the remote path template (default: ${PATH_TEMPLATE}), branch '${BRANCH}'.
3. Provide the PAT to the OS keyring (or env only with explicit opt-in flag);
   never put the token in config.toml or logs.
4. Run init -> add items -> sync -> inspect that only vaults/<vault_id>.cblob exists.
5. On a second device restore from Emergency Kit + pull and verify decrypt.
MSG
