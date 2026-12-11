"""
CVE lookup against the NVD 2.0 API.

Task 1 (final):
  * CPE-based matching via NVD's `virtualMatchString` using the CPE that
    scanner.py already extracts per port. Falls back to `keywordSearch` only
    when nmap returned no usable CPE.
  * Local SQLite cache (cve_cache.db) keyed by the query string, 7-day TTL, so
    repeat scans don't re-hit the API. A cached empty list is distinguished from
    a cache miss; failures are NOT cached so they retry next run.
  * NVD API key read from the NVD_API_KEY environment variable (never hard-coded),
    with exponential-backoff retry on 403/429 responses (NVD rate limiting).
  * Async core (aiohttp). search_cves_batch() looks up every discovered port
    concurrently with asyncio.gather. A backward-compatible sync wrapper
    search_cves(identifier, cpe=None) is kept so the CLI drivers don't break.
"""

import os
import re
import time
import json
import sqlite3
import asyncio

try:
    import aiohttp
    _HAVE_AIOHTTP = True
except ImportError:  # aiohttp is in requirements.txt; degrade gracefully if absent
    _HAVE_AIOHTTP = False

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ── Cache config ─────────────────────────────────────────────────────────────
CACHE_DB = "cve_cache.db"
CACHE_TTL = 7 * 24 * 60 * 60          # 7 days, in seconds

# ── Rate-limit / retry config ────────────────────────────────────────────────
MAX_RETRIES = 4                        # backoff sequence: 2 → 4 → 8 → 16 s
RESULTS_PER_PAGE = 5                   # triage default; not an exhaustive pull
REQUEST_TIMEOUT = 20                   # seconds per HTTP request

# API key is read from the environment so it's never committed to the repo.
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()


# ─────────────────────────────────────────────────────────────────────────────
# Severity helper
# ─────────────────────────────────────────────────────────────────────────────
def get_severity(score):
    """Convert a CVSS base score into a severity rating."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"

    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"


def clean_identifier(identifier):
    """
    Normalize a free-text service identifier for keyword fallback searching.
    (Only used when no CPE is available.)
    """
    identifier = re.sub(r"Ubuntu.*", "", identifier)   # drop distro patch noise
    identifier = identifier.replace("httpd", "")        # simplify Apache naming
    return identifier.strip()


# ─────────────────────────────────────────────────────────────────────────────
# CPE 2.2 → CPE 2.3 conversion
# ─────────────────────────────────────────────────────────────────────────────
def cpe22_to_cpe23(cpe):
    """
    Convert the CPE 2.2 URI nmap emits (e.g. 'cpe:/a:apache:http_server:2.4.52')
    into a CPE 2.3 formatted string suitable for NVD's virtualMatchString:
        cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*

    Returns None if the input isn't a usable CPE 2.2 URI. nmap sometimes returns
    a list of CPEs; the caller passes a single string, so we take what we're given.
    """
    if not cpe or not isinstance(cpe, str):
        return None
    cpe = cpe.strip()
    if not cpe.startswith("cpe:/"):
        # Already 2.3? Pass it straight through.
        if cpe.startswith("cpe:2.3:"):
            return cpe
        return None

    # Strip the 'cpe:/' prefix, split the remaining colon-delimited components.
    body = cpe[len("cpe:/"):]
    parts = body.split(":")
    # CPE 2.2 order: part, vendor, product, version, update, edition, language
    # CPE 2.3 has 11 components after 'cpe:2.3'. Pad missing trailing ones with '*'.
    parts = [p if p else "*" for p in parts]
    while len(parts) < 11:
        parts.append("*")
    parts = parts[:11]
    return "cpe:2.3:" + ":".join(parts)


# ─────────────────────────────────────────────────────────────────────────────
# SQLite cache (blocking; called via asyncio.to_thread from async code)
# ─────────────────────────────────────────────────────────────────────────────
def _init_cache():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS cve_cache ("
        "  query TEXT PRIMARY KEY,"
        "  response TEXT,"
        "  ts REAL"
        ")"
    )
    conn.commit()
    return conn


def _cache_get(query):
    """
    Return the cached list for `query` if present and within TTL, else None.
    A cached empty list ('[]') is a real hit and returns [] (not None), so
    services with genuinely no CVEs aren't re-fetched every run.
    """
    try:
        conn = _init_cache()
        row = conn.execute(
            "SELECT response, ts FROM cve_cache WHERE query = ?", (query,)
        ).fetchone()
        conn.close()
    except Exception as e:
        print(f"[cache] read error: {e}")
        return None

    if not row:
        return None
    response, ts = row
    if (time.time() - ts) > CACHE_TTL:
        return None                     # expired → treat as miss
    try:
        return json.loads(response)
    except Exception:
        return None


def _cache_put(query, vulnerabilities):
    """Store a successful result. Failures are never cached (see _fetch_cves)."""
    try:
        conn = _init_cache()
        conn.execute(
            "INSERT OR REPLACE INTO cve_cache (query, response, ts) VALUES (?, ?, ?)",
            (query, json.dumps(vulnerabilities), time.time()),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[cache] write error: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# Parse NVD response → simplified vuln dicts
# ─────────────────────────────────────────────────────────────────────────────
def _parse_vulnerabilities(data):
    vulnerabilities = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        description = descriptions[0]["value"] if descriptions else ""

        cvss = "N/A"
        metrics = cve.get("metrics", {})
        # Prefer CVSS v3.1, then v3.0, then v2 — whichever the record carries.
        if "cvssMetricV31" in metrics:
            cvss = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV30" in metrics:
            cvss = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV2" in metrics:
            cvss = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

        vulnerabilities.append({
            "cve": cve_id,
            "score": cvss,
            "severity": get_severity(cvss),
            "description": description,
        })
    return vulnerabilities


# ─────────────────────────────────────────────────────────────────────────────
# Async HTTP fetch with backoff
# ─────────────────────────────────────────────────────────────────────────────
async def _fetch_cves(session, params):
    """
    Perform one NVD query with exponential-backoff retry on 403/429.

    WHY only 403/429: those are NVD's rate-limit / throttling signals, which the
    API docs say to retry with increasing delay. Other statuses (e.g. 404, 5xx)
    are returned as empty rather than hammered. Raises on the final failure so
    the caller can avoid caching a bad result.
    """
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}

    delay = 2
    last_exc = None
    for attempt in range(MAX_RETRIES):
        try:
            async with session.get(
                NVD_API, params=params, headers=headers,
                timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
            ) as resp:
                if resp.status in (403, 429):
                    # Rate limited — back off and retry.
                    print(f"[nvd] {resp.status} rate-limited, retrying in {delay}s "
                          f"(attempt {attempt + 1}/{MAX_RETRIES})")
                    await asyncio.sleep(delay)
                    delay *= 2
                    continue
                if resp.status != 200:
                    # Raise (not return []) so search_cves_async's except path runs
                    # and a transient 5xx/404 is NOT cached as "0 CVEs" for the TTL.
                    raise RuntimeError(f"NVD returned HTTP {resp.status}")
                data = await resp.json()
                return _parse_vulnerabilities(data)
        except Exception as e:
            last_exc = e
            print(f"[nvd] request error: {e} (attempt {attempt + 1}/{MAX_RETRIES})")
            await asyncio.sleep(delay)
            delay *= 2

    # Exhausted retries — raise so the result is NOT cached and retries next run.
    raise RuntimeError(f"NVD lookup failed after {MAX_RETRIES} attempts: {last_exc}")


def _build_query(identifier, cpe):
    """
    Decide the NVD query params + a stable cache key.
    CPE-first (virtualMatchString); keyword fallback when no usable CPE.
    Returns (params, cache_key) or (None, None) when there's nothing to query.
    """
    cpe23 = cpe22_to_cpe23(cpe)
    if cpe23:
        return (
            {"virtualMatchString": cpe23, "resultsPerPage": RESULTS_PER_PAGE},
            f"cpe::{cpe23}",
        )

    keyword = clean_identifier(identifier or "")
    if keyword and keyword.lower() != "unknown":
        return (
            {"keywordSearch": keyword, "resultsPerPage": RESULTS_PER_PAGE},
            f"kw::{keyword.lower()}",
        )

    return None, None


# ─────────────────────────────────────────────────────────────────────────────
# Async public API
# ─────────────────────────────────────────────────────────────────────────────
async def search_cves_async(identifier, cpe=None, session=None):
    """
    Look up CVEs for a single service. CPE-based match if a CPE is present,
    otherwise a keyword fallback. Consults / populates the SQLite cache.
    """
    params, cache_key = _build_query(identifier, cpe)
    if not params:
        return []

    # Cache lookup (blocking sqlite → run off the event loop).
    cached = await asyncio.to_thread(_cache_get, cache_key)
    if cached is not None:
        return cached

    own_session = session is None
    if own_session:
        session = aiohttp.ClientSession()
    try:
        vulnerabilities = await _fetch_cves(session, params)
    except Exception as e:
        # Do NOT cache failures — surface empty for this run, retry next time.
        print(f"[nvd] lookup error (not cached): {e}")
        vulnerabilities = []
        # A failed fetch shouldn't poison the cache, so return early.
        if own_session:
            await session.close()
        return vulnerabilities
    else:
        await asyncio.to_thread(_cache_put, cache_key, vulnerabilities)
    finally:
        if own_session:
            await session.close()

    return vulnerabilities


async def _batch_async(entries):
    """Run all lookups concurrently on a single shared aiohttp session."""
    async with aiohttp.ClientSession() as session:
        tasks = [
            search_cves_async(e.get("identifier"), e.get("cpe"), session=session)
            for e in entries
        ]
        return await asyncio.gather(*tasks)


# ─────────────────────────────────────────────────────────────────────────────
# Sync wrappers (backward-compatible entry points for the CLI + Flask route)
# ─────────────────────────────────────────────────────────────────────────────
def search_cves_batch(entries):
    """
    Concurrent CVE lookup for a list of scanner entries (each a dict with
    'identifier' and 'cpe'). Returns a list aligned 1:1 with `entries`, each
    element being that service's list of vuln dicts.

    Safe to call from Flask's sync route handlers (no running event loop).
    Falls back to a sequential path if aiohttp isn't installed.
    """
    if not entries:
        return []
    if not _HAVE_AIOHTTP:
        print("[nvd] aiohttp not installed — falling back to sequential lookups")
        return [search_cves(e.get("identifier"), e.get("cpe")) for e in entries]
    return asyncio.run(_batch_async(entries))


def search_cves(identifier, cpe=None):
    """
    Backward-compatible single-service lookup used by the CLI drivers.
    `cpe` is optional so existing callers that pass only `identifier` still work.
    """
    if not _HAVE_AIOHTTP:
        # Minimal synchronous fallback using the same cache + query logic.
        return _search_cves_sync_fallback(identifier, cpe)
    return asyncio.run(search_cves_async(identifier, cpe))


def _search_cves_sync_fallback(identifier, cpe=None):
    """
    Pure-`requests` fallback for environments without aiohttp. Keeps the tool
    functional (cache + CPE matching + keyword fallback) even if the async stack
    is unavailable. No backoff loop here — kept intentionally simple.
    """
    try:
        import requests
    except ImportError:
        print("[nvd] neither aiohttp nor requests available — cannot look up CVEs")
        return []

    params, cache_key = _build_query(identifier, cpe)
    if not params:
        return []

    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        resp = requests.get(NVD_API, params=params, headers=headers,
                            timeout=REQUEST_TIMEOUT)
        if resp.status_code != 200:
            print(f"[nvd] status {resp.status_code}")
            return []
        vulnerabilities = _parse_vulnerabilities(resp.json())
    except Exception as e:
        print(f"[nvd] lookup error (not cached): {e}")
        return []

    _cache_put(cache_key, vulnerabilities)
    return vulnerabilities
