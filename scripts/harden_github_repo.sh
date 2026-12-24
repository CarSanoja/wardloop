#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-CarSanoja/wardloop}"

echo "Hardening GitHub repository settings for ${REPO}..."

# 1. Clean merge hygiene: squash/rebase only, auto-delete merged branches, enable security updates
gh api --method PATCH "repos/${REPO}" \
  -F allow_squash_merge=true \
  -F allow_rebase_merge=true \
  -F allow_merge_commit=false \
  -F delete_branch_on_merge=true \
  -F allow_update_branch=true \
  -F squash_merge_commit_title=PR_TITLE \
  -F squash_merge_commit_message=PR_BODY \
  >/dev/null

# 2. Enable Dependabot vulnerability alerts and automated security fixes
gh api --method PUT "repos/${REPO}/vulnerability-alerts" >/dev/null || true
gh api --method PUT "repos/${REPO}/automated-security-fixes" >/dev/null || true

# 3. Enable Private Vulnerability Reporting (active automatically on public repositories)
gh api --method PUT "repos/${REPO}/private-vulnerability-reporting" >/dev/null || true

# 4. Enforce Branch Protection on main
# Note: enforce_admins=false allows a solo maintainer to merge after CI passes without lockout;
# flip enforce_admins=true once a second active maintainer is added.
gh api --method PUT "repos/${REPO}/branches/main/protection" --input - <<'JSON' >/dev/null
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "Python 3.10",
      "Python 3.11",
      "Python 3.12",
      "Python 3.13",
      "Hardened Container Build",
      "Static Security Analysis (Bandit)",
      "Secret Scanning (Gitleaks)",
      "Workflow & Supply-Chain Audit",
      "CodeQL (Python)"
    ]
  },
  "enforce_admins": false,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true,
    "require_last_push_approval": false,
    "required_approving_review_count": 1
  },
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_conversation_resolution": true,
  "lock_branch": false,
  "allow_fork_syncing": true
}
JSON

echo "Branch protection and repository security settings applied cleanly to ${REPO}."
