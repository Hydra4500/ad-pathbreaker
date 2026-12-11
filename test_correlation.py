"""
Tests for network↔AD correlation (attack.extract_computers, attack.link_hosts_to_ad)
and the NVD non-200 caching fix (cve_lookup).

Run:  pytest -v test_correlation.py
"""

import asyncio
import sqlite3

import pytest

import attack
import cve_lookup


def scan_entry(host, port, hostname="", service="", product="", cpe=""):
    return {"host": host, "hostname": hostname, "port": port,
            "service": service, "product": product, "cpe": cpe}


# ─────────────────────────────────────────────────────────────────────────────
# Host → AD computer linking
# ─────────────────────────────────────────────────────────────────────────────
def test_extract_computers_reads_properties():
    data = {"20261201_computers.json": {"data": [
        {"Properties": {"name": "DC01.CORP.LOCAL", "dnshostname": "dc01.corp.local",
                        "samaccountname": "DC01$"}}]}}
    assert attack.extract_computers(data) == [
        {"name": "DC01.CORP.LOCAL", "dnshostname": "dc01.corp.local", "sam": "DC01$"}]


def test_link_matches_by_hostname_and_attaches_ports_and_cves():
    computers = [{"name": "DC01.CORP.LOCAL", "dnshostname": "dc01.corp.local", "sam": "DC01$"}]
    scan = [scan_entry("10.0.0.1", 445, "dc01.corp.local", "microsoft-ds"),
            scan_entry("10.0.0.1", 5985, "dc01.corp.local", "winrm")]
    out = attack.link_hosts_to_ad(scan, computers, {"10.0.0.1": ["CVE-0000-0001"]})
    assert out["unmatched"] == []
    (link,) = out["linked"]
    assert link["computer"] == "DC01.CORP.LOCAL"
    assert sorted(p["port"] for p in link["ports"]) == [445, 5985]
    assert link["cves"] == ["CVE-0000-0001"]


def test_link_unmatched_when_no_hostname():
    out = attack.link_hosts_to_ad([scan_entry("10.0.0.9", 80)],
                                  [{"name": "DC01.CORP.LOCAL", "dnshostname": "", "sam": ""}])
    assert out["linked"] == []
    assert out["unmatched"][0]["ip"] == "10.0.0.9"
    assert "no reverse-DNS" in out["unmatched"][0]["reason"]


def test_link_unmatched_when_hostname_has_no_ad_computer():
    out = attack.link_hosts_to_ad([scan_entry("10.0.0.5", 445, "workstation7.corp.local")],
                                  [{"name": "DC01.CORP.LOCAL", "dnshostname": "", "sam": ""}])
    assert out["linked"] == []
    assert "no matching AD computer" in out["unmatched"][0]["reason"]


def test_zip_computers_reads_sample():
    import os
    sample = os.path.join(os.path.dirname(__file__), "samples", "sharphound-sample.zip")
    comps = attack.zip_computers(sample)
    assert any(c["name"].startswith("DC01") for c in comps)


# ─────────────────────────────────────────────────────────────────────────────
# NVD non-200 is never cached as "0 CVEs"
# ─────────────────────────────────────────────────────────────────────────────
class _Resp:
    status = 500
    async def __aenter__(self): return self
    async def __aexit__(self, *a): return False
    async def json(self): return {}


class _Session:
    def __init__(self): self.calls = 0
    def get(self, *a, **k):
        self.calls += 1
        return _Resp()
    async def close(self): pass


def test_non_200_response_is_not_cached(tmp_path, monkeypatch):
    monkeypatch.setattr(cve_lookup, "CACHE_DB", str(tmp_path / "c.db"))
    monkeypatch.setattr(cve_lookup, "MAX_RETRIES", 2)

    async def _nosleep(*a, **k):
        return None
    monkeypatch.setattr(cve_lookup.asyncio, "sleep", _nosleep)

    sess = _Session()
    result = asyncio.run(
        cve_lookup.search_cves_async("Apache httpd 2.4.49",
                                     "cpe:/a:apache:http_server:2.4.49", session=sess))
    assert result == []                       # failure surfaced as empty for this run
    assert sess.calls == 2                    # retried, not short-circuited by a cache hit
    rows = sqlite3.connect(str(tmp_path / "c.db")).execute(
        "SELECT * FROM cve_cache").fetchall()
    assert rows == []                         # the HTTP 500 left nothing cached


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
