#!/usr/bin/env python3
"""Bitwarden vault cleanup tool - finds items with dead URLs and allows bulk archiving."""

import concurrent.futures
import getpass
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

BW_SERVER = "https://bw.stevegore.au"
SECRET_FILE = Path(__file__).parent / "bw.secret"
PORT = 8907


def read_secrets():
    secrets = {}
    for line in SECRET_FILE.read_text().strip().splitlines():
        key, _, value = line.partition(":")
        secrets[key.strip()] = value.strip()
    return secrets


def get_api_token(secrets):
    """Get an API access token via client_credentials grant."""
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": secrets["client_id"],
        "client_secret": secrets["client_secret"],
        "scope": "api",
        "deviceType": "6",
        "deviceIdentifier": "bw-cleanup-tool",
        "deviceName": "bw-cleanup",
    }).encode()
    req = urllib.request.Request(
        f"{BW_SERVER}/identity/connect/token",
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())["access_token"]
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        print(f"API auth failed ({e.code}): {body}")
        sys.exit(1)


def bw_cmd(*args, session=None):
    """Run a bw CLI command and return stdout."""
    env = os.environ.copy()
    env["BITWARDENCLI_APPDATA_DIR"] = str(Path(__file__).parent / ".bw-data")
    if session:
        env["BW_SESSION"] = session
    result = subprocess.run(
        ["bw", *args],
        capture_output=True, text=True, env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(f"bw {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def ensure_bw_logged_in(secrets):
    """Ensure bw CLI is logged in and unlocked. Returns session key."""
    data_dir = Path(__file__).parent / ".bw-data"
    data_dir.mkdir(exist_ok=True)

    # Set server
    try:
        bw_cmd("config", "server", BW_SERVER)
    except RuntimeError:
        pass  # may already be set

    # Check status
    try:
        status = json.loads(bw_cmd("status"))
    except Exception:
        status = {"status": "unauthenticated"}

    if status.get("status") == "unauthenticated":
        print("Logging in to Bitwarden via API key...")
        env = os.environ.copy()
        env["BW_CLIENTID"] = secrets["client_id"]
        env["BW_CLIENTSECRET"] = secrets["client_secret"]
        env["BITWARDENCLI_APPDATA_DIR"] = str(data_dir)
        result = subprocess.run(
            ["bw", "login", "--apikey"],
            capture_output=True, text=True, env=env,
        )
        if result.returncode != 0:
            print(f"Login failed: {result.stderr}")
            sys.exit(1)
        print("Logged in.")

    # Unlock
    status = json.loads(bw_cmd("status"))
    if status.get("status") == "locked":
        password = getpass.getpass("Enter your Bitwarden master password: ")
        env = os.environ.copy()
        env["BITWARDENCLI_APPDATA_DIR"] = str(data_dir)
        env["BW_PASSWORD"] = password
        result = subprocess.run(
            ["bw", "unlock", "--passwordenv", "BW_PASSWORD"],
            capture_output=True, text=True, env=env,
        )
        if result.returncode != 0:
            print(f"Unlock failed: {result.stderr}")
            sys.exit(1)
        # Extract session key from output
        for line in result.stdout.splitlines():
            if 'BW_SESSION="' in line:
                session = line.split('BW_SESSION="')[1].rstrip('"')
                return session
            if "BW_SESSION=" in line:
                session = line.split("BW_SESSION=")[1].strip().strip('"')
                return session
        print("Could not extract session key from unlock output.")
        print(result.stdout)
        sys.exit(1)
    elif status.get("status") == "unlocked":
        # Already unlocked but we need a session key - re-unlock
        password = getpass.getpass("Enter your Bitwarden master password (to get session): ")
        env = os.environ.copy()
        env["BITWARDENCLI_APPDATA_DIR"] = str(Path(__file__).parent / ".bw-data")
        env["BW_PASSWORD"] = password
        result = subprocess.run(
            ["bw", "unlock", "--passwordenv", "BW_PASSWORD"],
            capture_output=True, text=True, env=env,
        )
        if result.returncode != 0:
            print(f"Unlock failed: {result.stderr}")
            sys.exit(1)
        for line in result.stdout.splitlines():
            if 'BW_SESSION="' in line:
                return line.split('BW_SESSION="')[1].rstrip('"')
            if "BW_SESSION=" in line:
                return line.split("BW_SESSION=")[1].strip().strip('"')

    print("Unexpected vault status:", status.get("status"))
    sys.exit(1)


def fetch_items(session):
    """Fetch all decrypted vault items via bw CLI."""
    print("Fetching vault items...")
    raw = bw_cmd("list", "items", session=session)
    items = json.loads(raw)
    print(f"  Found {len(items)} total items.")
    return items


def extract_url_items(items):
    """Extract items that have login URIs. One row per item, multiple URIs grouped."""
    url_items = []
    for item in items:
        if item.get("type") != 1:  # Login type only
            continue
        login = item.get("login", {})
        uris = login.get("uris") or []
        http_uris = [
            u.get("uri", "") for u in uris
            if u.get("uri", "").startswith(("http://", "https://"))
        ]
        if http_uris:
            url_items.append({
                "id": item["id"],
                "name": item.get("name", ""),
                "username": login.get("username", ""),
                "uris": http_uris,
                "fields": item.get("fields") or [],
                "revisionDate": item.get("revisionDate", ""),
                "folderId": item.get("folderId"),
            })
    print(f"  Found {len(url_items)} items with HTTP URLs.")
    return url_items


TWO_PART_TLDS = {
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "web.za", "gov.za", "ac.za",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr", "re.kr", "pe.kr",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "co.id", "or.id", "web.id", "go.id",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.ph", "net.ph", "org.ph", "gov.ph",
    "com.tw", "net.tw", "org.tw", "gov.tw",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "co.il", "org.il", "net.il", "ac.il", "gov.il",
    "com.ar", "net.ar", "org.ar", "gov.ar",
    "com.mx", "net.mx", "org.mx", "gob.mx",
    "co.th", "or.th", "in.th", "ac.th", "go.th",
    "com.tr", "net.tr", "org.tr", "gov.tr",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
}


def get_parent_domain(hostname):
    """Return the parent domain if hostname is a subdomain, else None.
    e.g. 'lists.laridian.com' -> 'laridian.com'
         'celebrate.hoyts.com.au' -> 'hoyts.com.au'
         'example.com' -> None"""
    parts = hostname.split(".")
    # Check for two-part TLD (e.g. com.au, co.uk)
    if len(parts) >= 2 and ".".join(parts[-2:]) in TWO_PART_TLDS:
        # Need at least 4 parts: sub.domain.com.au
        if len(parts) <= 3:
            return None
        return ".".join(parts[-3:])
    # Simple TLD
    if len(parts) <= 2:
        return None
    return ".".join(parts[-2:])


BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {
    "User-Agent": BROWSER_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}


def _make_ssl_context():
    """Create an SSL context that doesn't verify certs (we just want to know if the host is up)."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_host_http(url, timeout=15):
    """Try HEAD then GET on a URL. Returns (status, status_code, error, final_url).
    Uses a lenient SSL context since we only care whether the host responds."""
    ctx = _make_ssl_context()
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, headers=BROWSER_HEADERS, method=method)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return ("alive", resp.status, None, resp.url)
        except urllib.error.HTTPError as e:
            return ("alive", e.code, None, e.url if hasattr(e, 'url') else url)
        except (urllib.error.URLError, socket.timeout, OSError):
            if method == "GET":
                raise
            continue
    return ("dead", None, "Connection failed", url)


def _check_cert(hostname):
    """Check SSL certificate validity for a hostname. Returns (ok, error_string)."""
    import ssl
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return (cert is not None, None)
    except ssl.SSLCertVerificationError as e:
        return (False, str(e))
    except Exception:
        return (None, None)  # Can't determine (no HTTPS, connection refused, etc.)


def _normalize_host(hostname):
    """Strip leading www. for comparison purposes."""
    h = (hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def _detect_redirect(original_uri, final_url):
    """If the final URL is on a meaningfully different host, return that URL. Otherwise None."""
    if not final_url:
        return None
    orig_host = _normalize_host(urllib.parse.urlparse(original_uri).hostname)
    final_host = _normalize_host(urllib.parse.urlparse(final_url).hostname)
    if final_host and final_host != orig_host:
        return final_url
    return None


def check_single_url(uri):
    """Check if a single URL resolves and is reachable. Returns status dict."""
    result = {"uri": uri, "status": "unknown", "status_code": None, "error": None,
              "parent_domain": None, "parent_status": None,
              "cert": None, "cert_error": None, "redirected_to": None}

    try:
        parsed = urllib.parse.urlparse(uri)
        hostname = parsed.hostname
        if not hostname:
            result["status"] = "invalid"
            result["error"] = "No hostname"
            return result

        parent = get_parent_domain(hostname)
        result["parent_domain"] = parent

        # DNS check
        socket.setdefaulttimeout(5)
        try:
            socket.getaddrinfo(hostname, None)
        except socket.gaierror as e:
            result["status"] = "dns_fail"
            result["error"] = f"DNS: {e}"
            if parent:
                result["parent_status"] = _check_parent(parent)
            return result

        # SSL cert check (only for https URLs)
        if parsed.scheme == "https":
            cert_ok, cert_err = _check_cert(hostname)
            if cert_ok is True:
                result["cert"] = "valid"
            elif cert_ok is False:
                result["cert"] = "invalid"
                result["cert_error"] = cert_err

        # HTTP check
        status, code, error, final_url = check_host_http(uri, timeout=15)
        result["status"] = status
        result["status_code"] = code
        result["error"] = error
        result["redirected_to"] = _detect_redirect(uri, final_url)

        if parent and status != "alive":
            result["parent_status"] = _check_parent(parent)
        return result

    except Exception as e:
        result["status"] = "dead"
        result["error"] = str(e)
        parent = result.get("parent_domain")
        if parent:
            result["parent_status"] = _check_parent(parent)
        return result


def _check_parent(domain):
    """Check if a parent domain resolves, responds, has a valid cert, and where it redirects."""
    try:
        socket.getaddrinfo(domain, None)
    except socket.gaierror:
        return {"status": "dns_fail"}

    # Check SSL certificate
    cert_ok, cert_error = _check_cert(domain)

    # HTTP check
    parent_url = f"https://{domain}"
    try:
        status, code, _, final_url = check_host_http(parent_url, timeout=8)
        result = {"status": status, "status_code": code}
    except Exception:
        try:
            parent_url = f"http://{domain}"
            status, code, _, final_url = check_host_http(parent_url, timeout=8)
            result = {"status": status, "status_code": code}
        except Exception:
            result = {"status": "dead"}
            final_url = None

    if cert_ok is True:
        result["cert"] = "valid"
    elif cert_ok is False:
        result["cert"] = "invalid"
        result["cert_error"] = cert_error

    redirect = _detect_redirect(parent_url, final_url)
    if redirect:
        result["redirected_to"] = redirect

    return result


def check_item_urls(item):
    """Check all URIs for an item. Returns item with uri_results list and overall status."""
    uri_results = []
    for uri in item["uris"]:
        uri_results.append(check_single_url(uri))

    # Overall status: alive if ANY uri is alive, otherwise worst status
    statuses = [r["status"] for r in uri_results]
    if "alive" in statuses:
        overall = "alive"
    elif "dns_fail" in statuses:
        overall = "dns_fail"
    elif "dead" in statuses:
        overall = "dead"
    elif "invalid" in statuses:
        overall = "invalid"
    else:
        overall = "unknown"

    return {**item, "uri_results": uri_results, "status": overall}


CACHE_FILE = Path(__file__).parent / ".url-cache.json"
CACHE_MAX_AGE = 7 * 24 * 3600  # 1 week in seconds


def load_cache():
    """Load URL check cache, discarding entries older than CACHE_MAX_AGE."""
    if not CACHE_FILE.exists():
        return {}
    try:
        data = json.loads(CACHE_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return {}
    now = time.time()
    return {url: entry for url, entry in data.items()
            if now - entry.get("ts", 0) < CACHE_MAX_AGE}


def save_cache(cache):
    """Persist the URL check cache to disk."""
    CACHE_FILE.write_text(json.dumps(cache, separators=(",", ":")))


def check_all_urls(url_items):
    """Check all URLs in parallel, using a 1-week disk cache."""
    cache = load_cache()
    total = len(url_items)
    total_uris = sum(len(i["uris"]) for i in url_items)

    cached_count = sum(
        1 for i in url_items if all(u in cache for u in i["uris"])
    )
    print(f"Checking {total_uris} URLs across {total} items ({cached_count} fully cached)...")

    now = time.time()
    done = 0
    lock = threading.Lock()

    def check_and_report(item):
        nonlocal done
        uri_results = []
        for uri in item["uris"]:
            if uri in cache:
                uri_results.append(cache[uri]["result"])
            else:
                result = check_single_url(uri)
                with lock:
                    cache[uri] = {"ts": now, "result": result}
                uri_results.append(result)

        # Overall status
        statuses = [r["status"] for r in uri_results]
        if "alive" in statuses:
            overall = "alive"
        elif "dns_fail" in statuses:
            overall = "dns_fail"
        elif "dead" in statuses:
            overall = "dead"
        elif "invalid" in statuses:
            overall = "invalid"
        else:
            overall = "unknown"

        with lock:
            done += 1
            if done % 20 == 0 or done == total:
                print(f"  Checked {done}/{total} items...")

        return {**item, "uri_results": uri_results, "status": overall}

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        checked = list(pool.map(check_and_report, url_items))

    save_cache(cache)

    dead = [i for i in checked if i["status"] in ("dns_fail", "dead", "invalid")]
    print(f"  Done. {len(dead)} items with dead/unreachable URLs found.")
    return checked


def soft_delete_items(api_token, item_ids):
    """Soft-delete (trash) items via Bitwarden API. Tries bulk first, then individual."""
    auth_headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }

    # Try bulk soft-delete with various endpoint/method combos
    data = json.dumps({"ids": item_ids}).encode()
    bulk_endpoints = [
        (f"{BW_SERVER}/api/ciphers/delete", "PUT"),
        (f"{BW_SERVER}/api/ciphers/delete", "POST"),
        (f"{BW_SERVER}/api/ciphers/bulk-delete", "POST"),
    ]
    for url, method in bulk_endpoints:
        req = urllib.request.Request(url, data=data, headers=auth_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15):
                return {"success": True, "archived": item_ids, "failures": []}
        except urllib.error.HTTPError:
            continue

    # Fallback: delete one by one
    successes = []
    failures = []
    for cid in item_ids:
        last_error = None
        single_endpoints = [
            (f"{BW_SERVER}/api/ciphers/{cid}/delete", "PUT"),
            (f"{BW_SERVER}/api/ciphers/{cid}/delete", "POST"),
            (f"{BW_SERVER}/api/ciphers/{cid}", "DELETE"),
        ]
        for url, method in single_endpoints:
            req = urllib.request.Request(url, headers=auth_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10):
                    successes.append(cid)
                    last_error = None
                    break
            except urllib.error.HTTPError as e:
                last_error = f"{method} {url} -> HTTP {e.code}: {e.read().decode()[:200]}"
        if last_error:
            failures.append({"id": cid, "error": last_error})

    return {"success": len(failures) == 0, "archived": successes, "failures": failures}


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bitwarden Vault Cleanup</title>
<style>
  :root {
    --bg: #0f1117;
    --surface: #1a1d27;
    --border: #2a2d3a;
    --text: #e1e4ed;
    --muted: #8b8fa3;
    --accent: #6c8cff;
    --danger: #ff6b6b;
    --warning: #ffa94d;
    --success: #51cf66;
    --dns-fail: #ff6b6b;
    --dead: #e67700;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 16px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: sticky;
    top: 0;
    z-index: 100;
  }
  .header h1 {
    font-size: 18px;
    font-weight: 600;
  }
  .header-actions {
    display: flex;
    gap: 12px;
    align-items: center;
  }
  .stats {
    font-size: 13px;
    color: var(--muted);
  }
  .btn {
    padding: 8px 16px;
    border: none;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.15s;
  }
  .btn:disabled { opacity: 0.4; cursor: not-allowed; }
  .btn-primary { background: var(--accent); color: #fff; }
  .btn-primary:hover:not(:disabled) { background: #5a7ae6; }
  .btn-danger { background: var(--danger); color: #fff; }
  .btn-danger:hover:not(:disabled) { background: #e55a5a; }
  .btn-outline {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--text);
  }
  .btn-outline:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }

  .filters {
    padding: 12px 24px;
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  .filter-btn {
    padding: 4px 12px;
    border-radius: 20px;
    font-size: 12px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }
  .filter-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .filter-btn .count { margin-left: 4px; opacity: 0.7; }

  .container { padding: 0; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  thead { background: var(--surface); position: sticky; top: 57px; z-index: 50; }
  th {
    text-align: left;
    padding: 10px 12px;
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--muted);
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    user-select: none;
  }
  th:hover { color: var(--text); }
  td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  tr:hover { background: rgba(108, 140, 255, 0.04); }
  tr.selected { background: rgba(108, 140, 255, 0.08); }

  .cb { width: 36px; text-align: center; }
  .cb input { width: 16px; height: 16px; cursor: pointer; accent-color: var(--accent); }

  .name-cell { font-weight: 500; }
  .url-cell a {
    color: var(--accent);
    text-decoration: none;
    word-break: break-all;
  }
  .url-cell a:hover { text-decoration: underline; }
  .user-cell { color: var(--muted); }

  .status-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 10px;
    font-size: 11px;
    font-weight: 600;
  }
  .status-dns_fail { background: rgba(255,107,107,0.15); color: var(--dns-fail); }
  .status-dead { background: rgba(230,119,0,0.15); color: var(--dead); }
  .status-invalid { background: rgba(255,107,107,0.15); color: var(--dns-fail); }
  .status-alive { background: rgba(81,207,102,0.15); color: var(--success); }

  .fields-toggle {
    color: var(--accent);
    cursor: pointer;
    font-size: 12px;
    border: none;
    background: none;
    padding: 0;
  }
  .fields-list {
    display: none;
    margin-top: 6px;
    font-size: 12px;
  }
  .fields-list.open { display: block; }
  .field-item {
    padding: 2px 0;
    color: var(--muted);
  }
  .field-item .field-name { color: var(--text); font-weight: 500; }

  .toast-container {
    position: fixed;
    bottom: 24px;
    right: 24px;
    z-index: 1000;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .toast {
    padding: 12px 20px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 500;
    animation: slideIn 0.2s ease;
    max-width: 400px;
  }
  .toast-success { background: #1a3a1a; color: var(--success); border: 1px solid #2a5a2a; }
  .toast-error { background: #3a1a1a; color: var(--danger); border: 1px solid #5a2a2a; }
  @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: none; opacity: 1; } }

  .modal-overlay {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.6);
    z-index: 200;
    align-items: center;
    justify-content: center;
  }
  .modal-overlay.open { display: flex; }
  .modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px;
    max-width: 480px;
    width: 90%;
  }
  .modal h2 { font-size: 16px; margin-bottom: 12px; }
  .modal p { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  .modal-actions { display: flex; gap: 8px; justify-content: flex-end; }

  .search-box {
    padding: 6px 12px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 13px;
    width: 220px;
  }
  .search-box:focus { outline: none; border-color: var(--accent); }

  .date-cell { color: var(--muted); font-size: 12px; white-space: nowrap; }
  .error-detail { color: var(--muted); font-size: 11px; margin-top: 2px; }
  .error-detail a { color: var(--warning); text-decoration: none; word-break: break-all; }
  .error-detail a:hover { text-decoration: underline; }
</style>
</head>
<body>

<div class="header">
  <h1>Bitwarden Vault Cleanup</h1>
  <div class="header-actions">
    <span class="stats" id="stats"></span>
    <input type="text" class="search-box" id="search" placeholder="Search items...">
    <button class="btn btn-danger" id="archiveBtn" disabled onclick="showArchiveModal()">Trash Selected</button>
  </div>
</div>

<div class="filters" id="filters"></div>

<div class="container">
  <table>
    <thead>
      <tr>
        <th class="cb"><input type="checkbox" id="selectAll" onchange="toggleSelectAll()"></th>
        <th onclick="sortBy('name')">Name</th>
        <th onclick="sortBy('uri')">URL</th>
        <th onclick="sortBy('username')">Username</th>
        <th onclick="sortBy('status')">Status</th>
        <th>Fields</th>
        <th onclick="sortBy('revisionDate')">Modified</th>
      </tr>
    </thead>
    <tbody id="tableBody"></tbody>
  </table>
</div>

<div class="modal-overlay" id="archiveModal">
  <div class="modal">
    <h2>Confirm Trash</h2>
    <p id="archiveMsg"></p>
    <div class="modal-actions">
      <button class="btn btn-outline" onclick="closeModal()">Cancel</button>
      <button class="btn btn-danger" id="confirmArchiveBtn" onclick="doArchive()">Move to Trash</button>
    </div>
  </div>
</div>

<div class="toast-container" id="toasts"></div>

<script>
const ALL_ITEMS = /*ITEMS_JSON*/[];
let items = [...ALL_ITEMS];
let selected = new Set();
let currentFilter = 'dead';  // default: show dead URLs
let currentSort = { key: 'name', asc: true };
let searchTerm = '';

function init() {
  renderFilters();
  applyFilter(currentFilter);
}

function hasParentDnsFail(item) {
  return (item.uri_results || []).some(r =>
    r.parent_status && r.parent_status.status === 'dns_fail'
  );
}

function hasCertError(item) {
  return (item.uri_results || []).some(r =>
    r.cert === 'invalid' ||
    (r.parent_status && r.parent_status.cert === 'invalid')
  );
}

function hasRedirect(item) {
  return (item.uri_results || []).some(r =>
    r.redirected_to ||
    (r.parent_status && r.parent_status.redirected_to)
  );
}

function renderFilters() {
  const counts = { all: ALL_ITEMS.length };
  ALL_ITEMS.forEach(i => { counts[i.status] = (counts[i.status] || 0) + 1; });
  const deadCount = (counts.dns_fail || 0) + (counts.dead || 0) + (counts.invalid || 0);
  const parentDnsFailCount = ALL_ITEMS.filter(hasParentDnsFail).length;
  const certErrorCount = ALL_ITEMS.filter(hasCertError).length;
  const redirectCount = ALL_ITEMS.filter(hasRedirect).length;

  const filters = [
    { key: 'dead', label: 'Dead/Unreachable', count: deadCount },
    { key: 'dns_fail', label: 'DNS Failure', count: counts.dns_fail || 0 },
    { key: 'parent_dns_fail', label: 'Parent DNS Fail', count: parentDnsFailCount },
    { key: 'cert_error', label: 'Cert Error', count: certErrorCount },
    { key: 'redirected', label: 'Redirected', count: redirectCount },
    { key: 'alive', label: 'Alive', count: counts.alive || 0 },
    { key: 'all', label: 'All', count: counts.all },
  ];

  document.getElementById('filters').innerHTML = filters.map(f =>
    `<button class="filter-btn ${f.key === currentFilter ? 'active' : ''}" onclick="applyFilter('${f.key}')">${f.label}<span class="count">(${f.count})</span></button>`
  ).join('');
}

function applyFilter(filter) {
  currentFilter = filter;
  selected.clear();
  updateArchiveBtn();
  if (filter === 'all') items = [...ALL_ITEMS];
  else if (filter === 'dead') items = ALL_ITEMS.filter(i => ['dns_fail', 'dead', 'invalid'].includes(i.status));
  else if (filter === 'parent_dns_fail') items = ALL_ITEMS.filter(hasParentDnsFail);
  else if (filter === 'cert_error') items = ALL_ITEMS.filter(hasCertError);
  else if (filter === 'redirected') items = ALL_ITEMS.filter(hasRedirect);
  else items = ALL_ITEMS.filter(i => i.status === filter);
  renderFilters();
  renderTable();
}

function renderTable() {
  let filtered = items;
  if (searchTerm) {
    const q = searchTerm.toLowerCase();
    filtered = items.filter(i =>
      i.name.toLowerCase().includes(q) ||
      (i.uris || []).some(u => u.toLowerCase().includes(q)) ||
      (i.username || '').toLowerCase().includes(q)
    );
  }

  // Sort
  const { key, asc } = currentSort;
  filtered.sort((a, b) => {
    let va, vb;
    if (key === 'uri') {
      va = ((a.uris || [])[0] || '').toLowerCase();
      vb = ((b.uris || [])[0] || '').toLowerCase();
    } else {
      va = (a[key] || '').toLowerCase();
      vb = (b[key] || '').toLowerCase();
    }
    if (va < vb) return asc ? -1 : 1;
    if (va > vb) return asc ? 1 : -1;
    return 0;
  });

  document.getElementById('stats').textContent =
    `${filtered.length} items shown | ${selected.size} selected`;

  const tbody = document.getElementById('tableBody');
  tbody.innerHTML = filtered.map(item => {
    const isSelected = selected.has(item.id);
    const fieldsHtml = (item.fields && item.fields.length)
      ? `<button class="fields-toggle" onclick="toggleFields('${item.id}')">
           ${item.fields.length} field${item.fields.length > 1 ? 's' : ''}
         </button>
         <div class="fields-list" id="fields-${item.id}">
           ${item.fields.map(f =>
             `<div class="field-item"><span class="field-name">${esc(f.name || 'unnamed')}:</span> ${esc(f.value || '(empty)')}</div>`
           ).join('')}
         </div>`
      : '<span style="color:var(--muted);font-size:12px">-</span>';

    const date = item.revisionDate ? new Date(item.revisionDate).toLocaleDateString() : '-';

    const urlsHtml = (item.uri_results || []).map(r => {
      // Cert badge for this URL
      let certHtml = '';
      if (r.cert === 'valid') certHtml = '<span class="status-badge status-alive" style="margin-left:6px">cert ok</span>';
      else if (r.cert === 'invalid') certHtml = `<span class="status-badge status-dead" style="margin-left:6px" title="${esc(r.cert_error || '')}">cert error</span>`;

      // Redirect badge for this URL
      let redirectHtml = '';
      if (r.redirected_to) redirectHtml = `<div class="error-detail">redirects to <a href="${esc(r.redirected_to)}" target="_blank" rel="noopener">${esc(r.redirected_to)}</a></div>`;

      // Parent info
      let parentHtml = '';
      if (r.parent_domain && r.status !== 'alive') {
        const ps = r.parent_status || {};
        const pLabel = ps.status === 'alive'
          ? `<span class="status-badge status-alive">parent alive</span>`
          : `<span class="status-badge status-${ps.status || 'dead'}">parent ${statusLabel(ps.status || 'dead').toLowerCase()}</span>`;
        let pCert = '';
        if (ps.cert === 'valid') pCert = ' <span class="status-badge status-alive">cert ok</span>';
        else if (ps.cert === 'invalid') pCert = ` <span class="status-badge status-dead" title="${esc(ps.cert_error || '')}">cert error</span>`;
        let pRedirect = '';
        if (ps.redirected_to) pRedirect = `<div class="error-detail" style="margin-left:12px">redirects to <a href="${esc(ps.redirected_to)}" target="_blank" rel="noopener">${esc(ps.redirected_to)}</a></div>`;
        parentHtml = `<div class="error-detail"><a href="https://${esc(r.parent_domain)}" target="_blank" rel="noopener">${esc(r.parent_domain)}</a> ${pLabel}${pCert}</div>${pRedirect}`;
      }
      return `<div style="margin-bottom:4px">
        <a href="${esc(r.uri)}" target="_blank" rel="noopener">${esc(r.uri)}</a>
        <span class="status-badge status-${r.status}" style="margin-left:6px">${statusLabel(r.status)}</span>${certHtml}
        ${r.error ? `<div class="error-detail">${esc(r.error)}</div>` : ''}
        ${r.status_code ? `<div class="error-detail">HTTP ${r.status_code}</div>` : ''}
        ${redirectHtml}
        ${parentHtml}
      </div>`;
    }).join('');

    return `<tr class="${isSelected ? 'selected' : ''}" data-id="${item.id}">
      <td class="cb"><input type="checkbox" ${isSelected ? 'checked' : ''} onchange="toggleSelect('${item.id}', event)"></td>
      <td class="name-cell">${esc(item.name)}</td>
      <td class="url-cell">${urlsHtml}</td>
      <td class="user-cell">${esc(item.username || '-')}</td>
      <td><span class="status-badge status-${item.status}">${statusLabel(item.status)}</span></td>
      <td>${fieldsHtml}</td>
      <td class="date-cell">${date}</td>
    </tr>`;
  }).join('');
}

function statusLabel(s) {
  const labels = { dns_fail: 'DNS Fail', dead: 'Unreachable', invalid: 'Invalid', alive: 'Alive' };
  return labels[s] || s;
}

function esc(s) {
  if (!s) return '';
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

function toggleFields(id) {
  const el = document.getElementById('fields-' + id);
  if (el) el.classList.toggle('open');
}

let lastChecked = null;
function toggleSelect(id, event) {
  if (event && event.shiftKey && lastChecked) {
    const rows = [...document.querySelectorAll('#tableBody tr')];
    const ids = rows.map(r => r.dataset.id);
    const a = ids.indexOf(lastChecked);
    const b = ids.indexOf(id);
    const [start, end] = a < b ? [a, b] : [b, a];
    for (let i = start; i <= end; i++) {
      selected.add(ids[i]);
    }
  } else {
    if (selected.has(id)) selected.delete(id);
    else selected.add(id);
  }
  lastChecked = id;
  updateArchiveBtn();
  renderTable();
}

function toggleSelectAll() {
  const allCheckbox = document.getElementById('selectAll');
  const visibleIds = [...document.querySelectorAll('#tableBody tr')].map(r => r.dataset.id);
  if (allCheckbox.checked) {
    visibleIds.forEach(id => selected.add(id));
  } else {
    visibleIds.forEach(id => selected.delete(id));
  }
  updateArchiveBtn();
  renderTable();
}

function updateArchiveBtn() {
  const btn = document.getElementById('archiveBtn');
  btn.disabled = selected.size === 0;
  btn.textContent = selected.size > 0 ? `Trash Selected (${selected.size})` : 'Trash Selected';
}

function sortBy(key) {
  if (currentSort.key === key) currentSort.asc = !currentSort.asc;
  else { currentSort.key = key; currentSort.asc = true; }
  renderTable();
}

function showArchiveModal() {
  if (selected.size === 0) return;
  const names = ALL_ITEMS.filter(i => selected.has(i.id)).map(i => i.name);
  document.getElementById('archiveMsg').textContent =
    `Move ${selected.size} item${selected.size > 1 ? 's' : ''} to trash? They can be restored within 30 days.`;
  document.getElementById('archiveModal').classList.add('open');
}

function closeModal() {
  document.getElementById('archiveModal').classList.remove('open');
}

async function doArchive() {
  const ids = [...selected];
  const btn = document.getElementById('confirmArchiveBtn');
  btn.disabled = true;
  btn.textContent = 'Archiving...';

  try {
    const resp = await fetch('/api/archive', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    const result = await resp.json();

    if (result.success || (result.archived && result.archived.length > 0)) {
      const archived = result.archived || ids;
      toast(`Moved ${archived.length} item${archived.length > 1 ? 's' : ''} to trash.`, 'success');
      // Remove archived items from data
      const archivedSet = new Set(archived);
      const removeSet = result.success ? new Set(ids) : archivedSet;
      for (let i = ALL_ITEMS.length - 1; i >= 0; i--) {
        if (removeSet.has(ALL_ITEMS[i].id)) ALL_ITEMS.splice(i, 1);
      }
      selected.clear();
      applyFilter(currentFilter);
      if (result.failures && result.failures.length > 0) {
        toast(`${result.failures.length} item(s) failed.`, 'error');
      }
    } else {
      toast(result.error || 'Archive failed.', 'error');
    }
  } catch (e) {
    toast('Request failed: ' + e.message, 'error');
  }

  closeModal();
  btn.disabled = false;
  btn.textContent = 'Move to Trash';
}

function toast(msg, type) {
  const container = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 5000);
}

document.getElementById('search').addEventListener('input', e => {
  searchTerm = e.target.value;
  renderTable();
});

init();
</script>
</body>
</html>"""


class CleanupHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler for the cleanup web UI."""

    api_token = ""
    html_content = ""

    def log_message(self, format, *args):
        pass  # Suppress request logs

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(self.html_content.encode())
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/archive":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length))
            ids = body.get("ids", [])

            result = soft_delete_items(self.api_token, ids)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(result).encode())
        else:
            self.send_error(404)


def main():
    print("=== Bitwarden Vault Cleanup ===\n")

    # 1. Read secrets
    secrets = read_secrets()

    # 2. Get API token (for archive operations)
    print("Getting API access token...")
    api_token = get_api_token(secrets)
    print("  API token acquired.\n")

    # 3. Login/unlock BW CLI
    session = ensure_bw_logged_in(secrets)
    print()

    # 4. Sync vault
    print("Syncing vault...")
    bw_cmd("sync", session=session)
    print("  Synced.\n")

    # 5. Fetch items
    items = fetch_items(session)
    url_items = extract_url_items(items)

    if not url_items:
        print("No items with URLs found.")
        return

    # 6. Check URLs
    print()
    checked = check_all_urls(url_items)

    # 7. Build HTML
    items_json = json.dumps(checked)
    html = HTML_TEMPLATE.replace("/*ITEMS_JSON*/[]", items_json)

    # 8. Serve
    CleanupHandler.api_token = api_token
    CleanupHandler.html_content = html

    server = http.server.HTTPServer(("127.0.0.1", PORT), CleanupHandler)
    url = f"http://127.0.0.1:{PORT}"
    print(f"\nServer running at {url}")
    print("Press Ctrl+C to stop.\n")

    # Open browser
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()


if __name__ == "__main__":
    main()
