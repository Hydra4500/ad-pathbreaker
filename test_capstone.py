"""
Test suite for the AD Attack Path Analyser capstone.

Covers the security-relevant and correctness-critical changes:
  * Zip-slip guard in attack.extract_zip (benign / traversal / absolute)
  * Cross-run isolation (fresh temp dir, no stale-data contamination)
  * attack.graph_to_json (node groups, edge severity, no reverse_ edges, dedup)
  * LDAPS host/port resolution (attack._resolve_ldap_target)
  * CPE 2.2 -> 2.3 conversion (cve_lookup.cpe22_to_cpe23)
  * secure_filename on upload path (werkzeug)

Run:
    pip install pytest --break-system-packages
    pytest -v

Tests that need optional deps (werkzeug) self-skip if those aren't installed,
so the suite never errors out on a partial environment.
"""

import os
import json
import zipfile

import pytest

import attack
import cve_lookup


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _make_zip(path, members):
    """Create a zip at `path` with {arcname: content} members."""
    with zipfile.ZipFile(path, "w") as zf:
        for arcname, content in members.items():
            zf.writestr(arcname, content)
    return str(path)


# ─────────────────────────────────────────────────────────────────────────────
# Zip-slip guard
# ─────────────────────────────────────────────────────────────────────────────
def test_extract_zip_benign(tmp_path):
    zip_path = _make_zip(tmp_path / "benign.zip", {"users.json": '{"data": []}'})
    dest = tmp_path / "out"
    result = attack.extract_zip(zip_path, str(dest))
    assert result == str(dest)
    assert (dest / "users.json").exists()


def test_extract_zip_rejects_traversal(tmp_path):
    zip_path = _make_zip(
        tmp_path / "evil.zip",
        {"../../tmp/pwned.txt": "malicious"},
    )
    dest = tmp_path / "out"
    result = attack.extract_zip(zip_path, str(dest))
    assert result is None                       # whole archive rejected
    # Nothing escaped the target directory.
    assert not (tmp_path.parent / "tmp" / "pwned.txt").exists()


def test_extract_zip_rejects_absolute(tmp_path):
    zip_path = _make_zip(
        tmp_path / "abs.zip",
        {"/etc/pwned.txt": "malicious"},
    )
    dest = tmp_path / "out"
    result = attack.extract_zip(zip_path, str(dest))
    assert result is None


# ─────────────────────────────────────────────────────────────────────────────
# Cross-run isolation (no stale-data contamination between analyses)
# ─────────────────────────────────────────────────────────────────────────────
def _groups_zip(path, group_name, member):
    payload = {
        "data": [
            {"Properties": {"name": group_name}, "Members": [{"Name": member}]}
        ]
    }
    return _make_zip(path, {"groups.json": json.dumps(payload)})


def test_no_cross_run_contamination(tmp_path, monkeypatch):
    # Run analyses from inside a temp cwd so any accidental shared "extracted/"
    # dir would be created here (and a regression would fail loudly).
    monkeypatch.chdir(tmp_path)

    zip_a = _groups_zip(tmp_path / "a.zip", "DOMAIN ADMINS", "bob")
    zip_b = _groups_zip(tmp_path / "b.zip", "DOMAIN ADMINS", "carol")

    paths_a = attack.analyze_zip(zip_a)
    paths_b = attack.analyze_zip(zip_b)

    assert any("bob" in p for p in paths_a)
    # Second run must NOT contain bob from the first run's leftovers.
    assert any("carol" in p for p in paths_b)
    assert not any("bob" in p for p in paths_b)


# ─────────────────────────────────────────────────────────────────────────────
# graph_to_json
# ─────────────────────────────────────────────────────────────────────────────
@pytest.fixture
def sample_relations():
    return [
        {"source": "bob",   "target": "Domain Admins", "type": "MemberOf"},
        {"source": "svc",   "target": "svc",           "type": "HasSPN"},
        {"source": "alice", "target": "Helpdesk",      "type": "MemberOf"},
        {"source": "eve",   "target": "FileServer",    "type": "ACL",
         "access": "GenericAll"},
    ]


def test_graph_to_json_node_groups(sample_relations):
    graph = attack.build_graph(sample_relations)
    doc = attack.graph_to_json(graph, sample_relations, [])
    groups = {n["id"]: n["group"] for n in doc["nodes"]}

    assert groups["Domain Admins"] == "high_priv"
    assert groups["svc"] == "kerberoastable"
    assert groups["Helpdesk"] == "medium_risk"
    assert groups["bob"] == "user"


def test_graph_to_json_edge_severity(sample_relations):
    graph = attack.build_graph(sample_relations)
    doc = attack.graph_to_json(graph, sample_relations, [])
    sev = {(e["from"], e["to"], e["label"]): e["severity"] for e in doc["edges"]}

    assert sev[("bob", "Domain Admins", "MemberOf")] == "critical"
    assert sev[("svc", "svc", "HasSPN")] == "high"
    assert sev[("alice", "Helpdesk", "MemberOf")] == "medium"
    assert sev[("eve", "FileServer", "GenericAll")] == "critical"


def test_graph_to_json_no_reverse_edges(sample_relations):
    graph = attack.build_graph(sample_relations)
    doc = attack.graph_to_json(graph, sample_relations, [])
    assert all(not e["label"].startswith("reverse_") for e in doc["edges"])


def test_graph_to_json_dedup():
    # Two identical MemberOf relations should collapse to a single edge.
    rels = [
        {"source": "bob", "target": "Domain Admins", "type": "MemberOf"},
        {"source": "bob", "target": "Domain Admins", "type": "MemberOf"},
    ]
    graph = attack.build_graph(rels)
    doc = attack.graph_to_json(graph, rels, [])
    forward = [e for e in doc["edges"] if e["from"] == "bob"]
    assert len(forward) == 1


# ─────────────────────────────────────────────────────────────────────────────
# LDAPS host/port resolution
# ─────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("dc_ip,use_ldaps,expected", [
    ("10.0.0.1",          False, ("10.0.0.1", 389)),
    ("10.0.0.1",          True,  ("10.0.0.1", 636)),
    ("10.0.0.1:389",      True,  ("10.0.0.1", 389)),   # caller-pinned port wins
    ("dc.corp.local:3269", True, ("dc.corp.local", 3269)),
])
def test_resolve_ldap_target(dc_ip, use_ldaps, expected):
    assert attack._resolve_ldap_target(dc_ip, use_ldaps) == expected


# ─────────────────────────────────────────────────────────────────────────────
# CPE 2.2 -> 2.3 conversion
# ─────────────────────────────────────────────────────────────────────────────
def test_cpe22_to_cpe23_basic():
    out = cve_lookup.cpe22_to_cpe23("cpe:/a:apache:http_server:2.4.52")
    assert out == "cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*"


def test_cpe22_to_cpe23_passthrough_23():
    src = "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"
    assert cve_lookup.cpe22_to_cpe23(src) == src


def test_cpe22_to_cpe23_invalid():
    assert cve_lookup.cpe22_to_cpe23("not-a-cpe") is None
    assert cve_lookup.cpe22_to_cpe23("") is None
    assert cve_lookup.cpe22_to_cpe23(None) is None


# ─────────────────────────────────────────────────────────────────────────────
# secure_filename on upload path
# ─────────────────────────────────────────────────────────────────────────────
def test_secure_filename_blocks_traversal():
    werkzeug = pytest.importorskip("werkzeug.utils")
    secure_filename = werkzeug.secure_filename
    # A traversal attempt is neutralised (no path separators survive).
    cleaned = secure_filename("../../etc/passwd")
    assert ".." not in cleaned
    assert "/" not in cleaned
    # A normal filename passes through essentially unchanged (not over-aggressive).
    assert secure_filename("sharphound_export.zip") == "sharphound_export.zip"
