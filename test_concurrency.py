"""
Tests for orchestrator.py — proves the scan→CVE chain and the AD analysis
actually run concurrently (a deterministic barrier, not a timing guess).

Run:  pytest -v test_concurrency.py
"""

import threading

import orchestrator


def test_scan_chain_and_ad_run_concurrently(monkeypatch):
    # Each branch signals it has started, then waits for the other. If the two
    # branches ran sequentially, the first would wait forever and the 5s timeout
    # would make the assert fail. Both completing proves they overlapped.
    scan_started = threading.Event()
    ad_started = threading.Event()

    def fake_scan(target):
        scan_started.set()
        assert ad_started.wait(5), "AD branch did not run concurrently with the scan"
        return [{"host": "10.0.0.1", "identifier": "svc", "port": 445, "cpe": ""}]

    monkeypatch.setattr(orchestrator, "run_scan", fake_scan)
    monkeypatch.setattr(orchestrator, "search_cves_batch", lambda scan: [[]])

    def ad_fn():
        ad_started.set()
        assert scan_started.wait(5), "scan branch did not run concurrently with AD"
        return (["[PATH] a → b"], {"nodes": [], "edges": [], "paths": []}, True)

    out = orchestrator.run_concurrent("10.0.0.0/24", ad_fn)
    assert out["scan"] and out["ad"][2] is True
    assert out["cve"] == [] and out["error"] is None


def test_cve_lines_flatten():
    scan = [{"host": "1.1.1.1", "identifier": "Apache httpd 2.4.49"}]
    vulns = [[{"cve": "CVE-0000-1", "severity": "HIGH"}]]
    assert orchestrator.cve_lines(scan, vulns) == [
        "1.1.1.1 | Apache httpd 2.4.49 → CVE-0000-1 (HIGH)"]


def test_no_target_and_no_ad_is_empty():
    assert orchestrator.run_concurrent("", None) == {
        "scan": [], "cve": [], "ad": None, "error": None}


def test_scan_error_does_not_break_ad(monkeypatch):
    def boom(target):
        raise RuntimeError("nmap not found")
    monkeypatch.setattr(orchestrator, "run_scan", boom)
    out = orchestrator.run_concurrent("10.0.0.0/24", lambda: (["[PATH] x"], {}, True))
    assert out["error"] and "nmap not found" in out["error"]
    assert out["ad"][0] == ["[PATH] x"]        # AD still completed


def test_cli_concurrent_scan_runs(tmp_path, capsys):
    """The --scan CLI path runs the concurrent orchestrator end-to-end on a ZIP."""
    import json, zipfile, main_full
    payload = {"data": [{"Properties": {"name": "DOMAIN ADMINS@E"},
                         "Members": [{"Name": "BOB@E"}]}]}
    zp = tmp_path / "s.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("20261201_groups.json", json.dumps(payload))
    args = main_full.build_parser().parse_args(["--scan", "--zip", str(zp)])
    rc = main_full.run_full_scan_cli(args)
    out = capsys.readouterr().out
    assert rc == 0
    assert "concurrently" in out.lower()
    assert "AD analysis complete" in out
    assert "Attack Path Analysis" in out


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
