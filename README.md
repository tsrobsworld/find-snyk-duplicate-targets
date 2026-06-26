# find-snyk-duplicate-targets

CLI to find Snyk targets for the **same repository URL** imported through two different SCM integrations, produce a reviewable report, then delete duplicate targets on the **remove** integration.

## Prerequisites

- Go 1.26+
- Snyk credentials: `SNYK_TOKEN` (or OAuth env vars for Gov)

## Install

```bash
make build    # bin/snyk-find-duplicate-target
```

## Usage

Two-phase workflow: **discover** → review report → **apply**.

```bash
export SNYK_TOKEN=...

# 1. Find duplicates (uses source_types filter on targets API)
snyk-find-duplicate-target discover \
  --snyk-group-id "$SNYK_GROUP_ID" \
  --remove-integration github \
  --keep-integration github-enterprise \
  --output report.json

# Optional: limit to specific orgs
  --org-id <UUID>   # repeatable

# 2. Review report.json

# 3. Dry-run (must specify --action)
snyk-find-duplicate-target apply --input report.json --action delete
snyk-find-duplicate-target apply --input report.json --action deactivate
snyk-find-duplicate-target apply --input report.json --action activate

# 4. Execute
snyk-find-duplicate-target apply --input report.json --action delete --confirm
snyk-find-duplicate-target apply --input report.json --action deactivate --confirm

# Undo deactivate (reactivates projects; report entry returns to pending)
snyk-find-duplicate-target apply --input report.json --action activate --confirm
```

### Apply actions (`--action` required)

| `--action` | Behavior |
|------------|----------|
| `delete` | Deletes remove-integration **targets** (projects cascade) |
| `deactivate` | Deactivates all **projects** on remove-integration targets; targets stay in Snyk |
| `activate` | Reactivates projects on **deactivated** report entries (undo deactivate); status returns to `pending` |

### Flags

| Flag | Meaning |
|------|---------|
| `--remove-integration` | Integration type whose duplicate targets will be deleted (e.g. `github`) |
| `--keep-integration` | Integration type whose targets are preserved (e.g. `github-enterprise`) |

### How discover works

Per Snyk org:

1. Loads integrations (`GET /v1/org/{org_id}/integrations`) and checks both integration type keys exist.
2. Fetches targets filtered by `source_types` (e.g. `github,github-enterprise`) via `GET /rest/orgs/{org_id}/targets?source_types=...`.
3. Skips targets with empty/null `attributes.url`.
4. Matches normalized URLs present on **both** integrations.
5. Writes remove-side target ids to the report for deletion; keep-side target ids are stored for audit.

### Integration type keys

Use the keys from the org integrations map, for example:

| Key | Example |
|-----|---------|
| `github` | GitHub |
| `github-cloud-app` | GitHub App |
| `github-enterprise` | GitHub Enterprise |
| `gitlab` | GitLab |
| `bitbucket-cloud` | Bitbucket Cloud |

## Regional API

```bash
export SNYK_API=https://api.eu.snyk.io
snyk-find-duplicate-target discover --snyk-tenant SNYK-EU-01 ...
```

## Development

```bash
make test
make lint
```

## Safety

- **Discover** never deletes resources.
- **Apply** without `--confirm` is dry-run only.
- Target deletion is irreversible; Snyk cascades associated projects.
