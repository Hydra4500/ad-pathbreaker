"""
Tests for evidence-backed attack paths (attack.find_confirmed_paths and
attack.find_unconfirmed_shared_membership).

Run:  pytest -v test_attack_paths.py
"""

import json
import zipfile

import pytest

import attack

DA = "DOMAIN ADMINS@EXAMPLE.LOCAL"


def member(src, grp, ev="20261201_groups.json"):
    return {"source": src, "target": grp, "type": "MemberOf", "evidence": ev}


def acl(src, obj, right, ev="20261201_acls.json"):
    return {"source": src, "target": obj, "type": "ACL", "access": right, "evidence": ev}


def paths_of(relations):
    return [p for p in attack.analyze_attack_paths(relations) if p.startswith("[PATH]")]


def reviews_of(relations):
    return [p for p in attack.analyze_attack_paths(relations) if p.startswith("[REVIEW]")]


# ─────────────────────────────────────────────────────────────────────────────
# False path that the old reverse-edge search reported
# ─────────────────────────────────────────────────────────────────────────────
def test_shared_group_does_not_create_a_path():
    rels = [
        member("BOB@EXAMPLE.LOCAL", DA),
        member("CAROL@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
        member("BOB@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
    ]
    paths = paths_of(rels)
    assert not any("CAROL" in p for p in paths)
    assert not any(p.startswith("[PATH] BACKUP STAFF") for p in paths)


def test_shared_group_is_listed_for_review_not_claimed():
    rels = [
        member("BOB@EXAMPLE.LOCAL", DA),
        member("CAROL@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
        member("BOB@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
    ]
    rev = reviews_of(rels)
    assert len(rev) == 1
    assert "CAROL@EXAMPLE.LOCAL" in rev[0] and "BOB@EXAMPLE.LOCAL" in rev[0]
    assert "grants no rights" in rev[0]
    assert "No path from CAROL@EXAMPLE.LOCAL" in rev[0]


# ─────────────────────────────────────────────────────────────────────────────
# Confirmed chains carry evidence and a fix
# ─────────────────────────────────────────────────────────────────────────────
def test_nested_group_path_is_confirmed_with_evidence_and_fix():
    rels = [
        member("ALICE@EXAMPLE.LOCAL", "HELPDESK@EXAMPLE.LOCAL", ev="20261201_groups.json"),
        member("HELPDESK@EXAMPLE.LOCAL", DA, ev="20261201_groups.json"),
    ]
    (path,) = [p for p in paths_of(rels) if p.startswith("[PATH] ALICE")]
    assert path.startswith("[PATH] ALICE@EXAMPLE.LOCAL → HELPDESK@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed)")
    assert "20261201_groups.json: ALICE@EXAMPLE.LOCAL is a member of HELPDESK@EXAMPLE.LOCAL" in path
    assert "fix (breaking any one step is enough): remove ALICE@EXAMPLE.LOCAL from HELPDESK@EXAMPLE.LOCAL OR remove HELPDESK@EXAMPLE.LOCAL from DOMAIN ADMINS@EXAMPLE.LOCAL" in path


def test_dangerous_acl_right_is_a_confirmed_path():
    rels = [acl("SVC_SQL@EXAMPLE.LOCAL", DA, "WriteDacl")]
    (path,) = paths_of(rels)
    assert "SVC_SQL@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed)" in path
    assert "remove the WriteDacl right of SVC_SQL@EXAMPLE.LOCAL over DOMAIN ADMINS@EXAMPLE.LOCAL" in path


def test_non_dangerous_acl_right_is_not_a_path():
    rels = [acl("READER@EXAMPLE.LOCAL", DA, "ReadProperty")]
    assert paths_of(rels) == []


def test_direct_member_path_is_confirmed():
    rels = [member("BOB@EXAMPLE.LOCAL", DA, ev="20261201_groups.json")]
    (path,) = paths_of(rels)
    assert path.startswith("[PATH] BOB@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed)")


def test_confirmed_shared_membership_is_not_reviewed_twice():
    # ALICE reaches DA by a confirmed chain, so her shared group with BOB needs no review.
    rels = [
        member("ALICE@EXAMPLE.LOCAL", "HELPDESK@EXAMPLE.LOCAL"),
        member("HELPDESK@EXAMPLE.LOCAL", DA),
        member("BOB@EXAMPLE.LOCAL", DA),
        member("BOB@EXAMPLE.LOCAL", "HELPDESK@EXAMPLE.LOCAL"),
    ]
    assert reviews_of(rels) == []


# ─────────────────────────────────────────────────────────────────────────────
# Evidence is recorded from the source files
# ─────────────────────────────────────────────────────────────────────────────
def test_extract_relations_records_source_file(tmp_path):
    payload = {"data": [{"Properties": {"name": DA}, "Members": [{"Name": "BOB@EXAMPLE.LOCAL"}]}]}
    zp = tmp_path / "s.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("20261201_groups.json", json.dumps(payload))
    rels = attack.extract_relations(attack.load_all_json(attack.extract_zip(str(zp), str(tmp_path / "x"))))
    assert rels == [{"source": "BOB@EXAMPLE.LOCAL", "target": DA, "type": "MemberOf", "evidence": "20261201_groups.json"}]


def test_old_style_relations_without_evidence_still_work():
    # Relations from earlier code have no "evidence" key; the path must still format.
    rels = [{"source": "BOB@EXAMPLE.LOCAL", "target": DA, "type": "MemberOf"}]
    (path,) = paths_of(rels)
    assert "unknown source: BOB@EXAMPLE.LOCAL is a member of" in path


def test_graph_nodes_still_include_privileged_group():
    # The vis-network graph still contains group nodes that only appear as targets.
    rels = [member("BOB@EXAMPLE.LOCAL", DA)]
    doc = attack.graph_to_json(attack.build_graph(rels), rels, [])
    assert DA in {n["id"] for n in doc["nodes"]}


# ─────────────────────────────────────────────────────────────────────────────
# Owned / starting-principal pathfinding
# ─────────────────────────────────────────────────────────────────────────────
def test_paths_from_principal_filters_to_foothold():
    rels = [
        member("ALICE@EXAMPLE.LOCAL", "HELPDESK@EXAMPLE.LOCAL"),
        member("HELPDESK@EXAMPLE.LOCAL", DA),
        member("BOB@EXAMPLE.LOCAL", DA),
    ]
    chains = attack.find_paths_from_principal(rels, "ALICE@EXAMPLE.LOCAL")
    assert len(chains) == 1
    assert chains[0]["nodes"] == ["ALICE@EXAMPLE.LOCAL", "HELPDESK@EXAMPLE.LOCAL", DA]


def test_paths_from_principal_empty_when_no_confirmed_path():
    rels = [
        member("BOB@EXAMPLE.LOCAL", DA),
        member("CAROL@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
        member("BOB@EXAMPLE.LOCAL", "BACKUP STAFF@EXAMPLE.LOCAL"),
    ]
    assert attack.find_paths_from_principal(rels, "CAROL@EXAMPLE.LOCAL") == []


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
