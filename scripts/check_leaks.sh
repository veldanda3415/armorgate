#!/usr/bin/env bash
# Fail if staged (or, with --all, tracked) files contain secrets or private identifiers.
# The GCP project ID is read from your local gcloud config at run time, so it is
# never written into the repo. Install as a hook:  ln -sf ../../scripts/check_leaks.sh .git/hooks/pre-commit
set -euo pipefail

patterns=(
  'ya29\.[0-9A-Za-z_-]{20,}'                 # Google OAuth access token
  'AIza[0-9A-Za-z_-]{35}'                    # Google API key
  '"private_key"\s*:'                        # service-account JSON
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  'gh[pousr]_[0-9A-Za-z]{30,}'               # GitHub tokens
  'billingAccounts/[0-9A-F-]{10,}'
  '"refresh_token"\s*:'
)
project="${MODEL_ARMOR_PROJECT:-$(gcloud config get project 2>/dev/null || true)}"
[[ -n "$project" && "$project" != "(unset)" ]] && patterns+=("$project")
email="$(git config user.email 2>/dev/null || true)"
[[ -n "$email" ]] && patterns+=("$email")

if [[ "${1:-}" == "--all" ]]; then
  files=$(git ls-files)
else
  files=$(git diff --cached --name-only --diff-filter=ACM)
fi
[[ -z "$files" ]] && exit 0

# Raw text in audit logs or results must never be committed.
bad_paths=$(echo "$files" | grep -E '(\.jsonl$|\.gguf$|(^|/)\.env$|credentials.*\.json$)' || true)
if [[ -n "$bad_paths" ]]; then
  echo "check_leaks: refusing to commit these paths:"; echo "$bad_paths"; exit 1
fi

regex=$(IFS='|'; echo "${patterns[*]}")
hits=$(echo "$files" | xargs -r grep -nIE -- "$regex" 2>/dev/null | grep -v '^scripts/check_leaks.sh:' || true)
if [[ -n "$hits" ]]; then
  echo "check_leaks: possible secret or private identifier found:"
  echo "$hits" | cut -c1-160
  exit 1
fi
echo "check_leaks: clean ($(echo "$files" | wc -l) files)"
