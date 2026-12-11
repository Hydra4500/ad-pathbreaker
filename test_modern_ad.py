"""
Tests for modern-AD escalation logic (attack.py): ACL mask→rights mapping,
ACE→relation building, Shadow Credentials, and remote-access correlation.

The binary nTSecurityDescriptor unpack (parse_ntsecuritydescriptor) is delegated
to impacket and is verified on a host that has impacket (e.g. Kali) — see
docs/testing-milestones.md. Everything below is the pure logic Capstone owns and
runs without impacket.

Run:  pytest -v test_modern_ad.py
"""

import attack

DA = "DOMAIN ADMINS@EXAMPLE.LOCAL"


# ─────────────────────────────────────────────────────────────────────────────
# Access-mask → right names
# ─────────────────────────────────────────────────────────────────────────────
def test_mask_bits_map_to_rights():
    assert attack._mask_to_rights(attack.ADS_RIGHT_GENERIC_ALL) == ["GenericAll"]
    assert attack._mask_to_rights(attack.ADS_RIGHT_GENERIC_WRITE) == ["GenericWrite"]
    assert attack._mask_to_rights(attack.ADS_RIGHT_WRITE_DAC) == ["WriteDacl"]
    assert attack._mask_to_rights(attack.ADS_RIGHT_WRITE_OWNER) == ["WriteOwner"]
    assert attack._mask_to_rights(0) == []


def test_force_change_password_requires_its_guid():
    m = attack.ADS_RIGHT_DS_CONTROL_ACCESS
    assert attack._mask_to_rights(m, attack.FORCE_CHANGE_PASSWORD_GUID) == ["ForceChangePassword"]
    assert attack._mask_to_rights(m, "00000000-0000-0000-0000-000000000000") == []
    assert attack._mask_to_rights(m, None) == []


# ─────────────────────────────────────────────────────────────────────────────
# ACE tuples → relations
# ─────────────────────────────────────────────────────────────────────────────
def test_aces_resolve_sid_to_name():
    rels = attack.aces_to_relations(
        [("S-1-5-21-1105", attack.ADS_RIGHT_GENERIC_ALL, None)],
        DA, {"S-1-5-21-1105": "EVIL@EXAMPLE.LOCAL"})
    assert rels == [{"source": "EVIL@EXAMPLE.LOCAL", "target": DA, "type": "ACL",
                     "access": "GenericAll", "evidence": "ldap:nTSecurityDescriptor"}]


def test_aces_keep_unresolved_sid_visible():
    rels = attack.aces_to_relations([("S-1-5-21-9", attack.ADS_RIGHT_WRITE_DAC, None)], DA)
    assert rels[0]["source"] == "S-1-5-21-9"
    assert rels[0]["access"] == "WriteDacl"


def test_acl_edge_from_aces_becomes_confirmed_path():
    rels = attack.aces_to_relations(
        [("S-1-5-21-9", attack.ADS_RIGHT_GENERIC_ALL, None)], DA,
        {"S-1-5-21-9": "EVIL@EXAMPLE.LOCAL"})
    paths = [p for p in attack.analyze_attack_paths(rels) if p.startswith("[PATH]")]
    assert any("EVIL@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed)" in p for p in paths)


# ─────────────────────────────────────────────────────────────────────────────
# Shadow Credentials (GenericWrite/All over a user/computer, not a group)
# ─────────────────────────────────────────────────────────────────────────────
def test_shadow_credentials_over_user_object():
    rels = [{"source": "EVIL@EXAMPLE.LOCAL", "target": "VICTIM@EXAMPLE.LOCAL", "type": "ACL",
             "access": "GenericWrite", "evidence": "ldap:nTSecurityDescriptor"}]
    out = attack.shadow_credential_findings(rels)
    assert len(out) == 1
    assert "Shadow Credentials" in out[0] and "VICTIM@EXAMPLE.LOCAL" in out[0]
    assert "msDS-KeyCredentialLink" in out[0]


def test_shadow_credentials_excludes_group_targets():
    rels = [
        {"source": "X@E", "target": "HELPDESK@E", "type": "ACL", "access": "GenericAll", "evidence": "e"},
        {"source": "A@E", "target": "HELPDESK@E", "type": "MemberOf", "evidence": "e"},  # HELPDESK is a group
    ]
    assert attack.shadow_credential_findings(rels) == []


# ─────────────────────────────────────────────────────────────────────────────
# Remote-access correlation (membership + open port)
# ─────────────────────────────────────────────────────────────────────────────
def test_remote_access_winrm_when_port_open():
    paths = ["[CRITICAL] Privilege escalation: BOB → member of 'Remote Management Users' → compromise"]
    out = attack.remote_access_findings(paths, {5985, 445})
    assert len(out) == 1 and "WinRM" in out[0] and "5985" in out[0]


def test_remote_access_rdp_requires_open_port():
    paths = ["[MEDIUM] Delegation abuse: BOB → member of 'Remote Desktop Users' → lateral"]
    assert attack.remote_access_findings(paths, {445}) == []          # 3389 closed
    assert len(attack.remote_access_findings(paths, {3389})) == 1     # 3389 open


def test_remote_access_none_without_membership():
    assert attack.remote_access_findings(["[HIGH] Kerberoasting: svc ..."], {5985, 3389}) == []


# ─────────────────────────────────────────────────────────────────────────────
# LDAP bind selection (simple vs Kerberos/GSSAPI)
# ─────────────────────────────────────────────────────────────────────────────
def test_bind_kwargs_simple_uses_password():
    assert attack._bind_kwargs("ksimpson", "ksimpson", False) == {
        "user": "ksimpson", "password": "ksimpson"}


def test_bind_kwargs_kerberos_uses_ticket_not_password():
    from ldap3 import SASL, KERBEROS
    kw = attack._bind_kwargs("ksimpson", "ksimpson", True)
    assert kw == {"authentication": SASL, "sasl_mechanism": KERBEROS}
    assert "password" not in kw   # GSSAPI never sends the password


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
