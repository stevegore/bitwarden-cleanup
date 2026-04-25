# Bitwarden Vault Cleanup

A local tool for finding stale entries in a self-hosted Bitwarden/Vaultwarden vault. It checks every saved URL to see if it still resolves, then serves a web report where you can review and bulk-trash items.

## Features

- Checks all vault login URLs for DNS resolution and HTTP reachability
- Detects SSL certificate errors
- Detects redirects to different hosts (e.g. domain was acquired by another company)
- For subdomains, checks whether the parent domain is still alive (handles compound TLDs like `.com.au`, `.co.uk`)
- Caches URL check results for 1 week to speed up repeat runs
- Local web UI with filters: Dead/Unreachable, DNS Failure, Parent DNS Fail, Cert Error, Redirected, Alive, All
- Sortable columns, search, clickable URLs
- Expandable custom fields per item
- Multi-select with shift-click, select all, bulk trash with confirmation

## Prerequisites

- Python 3.10+
- [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`)
- A `bw.secret` file in the project directory with your API credentials:

```
client_id: user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
client_secret: xxxxxxxxxxxxxxxxxxxxxxxxxxxx
scope: api
grant_type: client_credentials
```

You can generate API credentials from your Bitwarden web vault under Settings > Security > Keys > API Key.

## Usage

```bash
python3 bw_cleanup.py
```

The script will:

1. Authenticate with the Bitwarden API and CLI (prompts for master password)
2. Sync and fetch all vault items
3. Check each URL in parallel (20 threads), using cached results where available
4. Open a web report at `http://127.0.0.1:8907`

Press `Ctrl+C` to stop the server.

## Files

| File | Purpose |
|---|---|
| `bw_cleanup.py` | Main script |
| `bw.secret` | API credentials (do not commit) |
| `.url-cache.json` | Auto-generated URL check cache (1 week TTL) |
| `.bw-data/` | CLI data directory (keeps auth isolated from your main `bw` config) |

## Trashing items

"Trash" uses Vaultwarden's soft-delete API. Trashed items can be restored from the web vault within 30 days before they are permanently deleted.
