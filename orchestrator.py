"""Concurrent orchestration of the scan→CVE chain and the AD analysis.

The nmap scan and CVE lookup run in sequence with each other (CVE needs the
scan's service data), but that whole chain runs *concurrently* with the Active
Directory analysis, because the two are independent. ``asyncio.gather`` drives
both branches and ``run_in_executor`` lets the blocking scanner / LDAP code run
without blocking the event loop. ``on_event(name, payload)`` fires as each stage
finishes; the web layer turns those into Server-Sent Events so the interface
fills in as results arrive instead of only after everything completes.
"""
from __future__ import annotations

import asyncio

from scanner import run_scan
from cve_lookup import search_cves_batch


def cve_lines(scan_results: list, all_vulns: list) -> list:
    """Flatten batch CVE results into 'host | service → CVE (severity)' lines."""
    lines = []
    for r, vulns in zip(scan_results, all_vulns):
        for v in vulns:
            lines.append(f"{r['host']} | {r['identifier']} → {v['cve']} ({v['severity']})")
    return lines


async def _scan_then_cve(target, on_event, loop) -> dict:
    """nmap, then CVE lookup — sequential pair. Errors are captured, not raised,
    so a scan failure never kills the AD branch running alongside it."""
    if not target:
        return {"scan": [], "cve": [], "error": None}
    try:
        scan_results = await loop.run_in_executor(None, run_scan, target)
        on_event("scan", scan_results)
        all_vulns = await loop.run_in_executor(None, search_cves_batch, scan_results)
        cves = cve_lines(scan_results, all_vulns)
        on_event("cve", cves)
        return {"scan": scan_results, "cve": cves, "error": None}
    except Exception as e:
        on_event("scan_error", str(e))
        return {"scan": [], "cve": [], "error": f"Scan error: {e}"}


async def _ad(ad_fn, on_event, loop) -> dict:
    """ad_fn is a 0-arg callable returning the analyze_*_graph tuple, or None."""
    if ad_fn is None:
        return {"ad": None}
    result = await loop.run_in_executor(None, ad_fn)
    on_event("ad", result)
    return {"ad": result}


async def orchestrate(target, ad_fn, on_event=lambda *_: None) -> dict:
    """Run scan→CVE concurrently with the AD analysis.

    Returns {"scan": [...], "cve": [...], "ad": <ad_fn result or None>,
             "error": str | None}.
    """
    loop = asyncio.get_running_loop()
    net, ad = await asyncio.gather(
        _scan_then_cve(target, on_event, loop),
        _ad(ad_fn, on_event, loop),
    )
    return {"scan": net["scan"], "cve": net["cve"], "ad": ad["ad"], "error": net["error"]}


def run_concurrent(target, ad_fn, on_event=lambda *_: None) -> dict:
    """Blocking wrapper for non-async callers (e.g. a Flask request handler)."""
    return asyncio.run(orchestrate(target, ad_fn, on_event))
