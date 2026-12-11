# Testing the three milestones

Setup (once):

```bash
cd "Cap(1)/Capstone/Capstone"
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt pytest
pip install impacket                                # Kali only; enables live ACL parsing (M2)
python samples/make_sample_zip.py                   # builds samples/sharphound-sample.zip
```

## Automated tests (all milestones)

```bash
pytest -v test_capstone.py test_attack_paths.py test_correlation.py test_modern_ad.py
```

44 tests. `test_capstone.py` + `test_attack_paths.py` are the original 26 plus
owned-principal; `test_correlation.py` covers the NVD cache fix and host linking;
`test_modern_ad.py` covers ACL mask→rights, Shadow Credentials and remote access.

The binary `parse_ntsecuritydescriptor` is impacket-delegated and is **not** in the
automated suite (impacket isn't guaranteed present); verify it live on a DC (M2 below).

## Milestone 1 — interactive graph, with the sample ZIP

```bash
python app.py        # opens http://localhost:5000
```

1. Leave the target IP blank, pick **SharpHound ZIP**, upload `samples/sharphound-sample.zip`, Run.
2. In **Attack Graph**: nodes are coloured by type (red = high-value e.g. DOMAIN ADMINS,
   blue = group, dark = user). Escalation edges are solid; informational edges (e.g.
   `STALE_ADMIN`) are dashed.
3. Click an edge → the side panel shows its source file (evidence) and the one-step fix.
4. Set **Owned principal** to `ALICE@EXAMPLE.LOCAL` → the ALICE → HELPDESK → DOMAIN ADMINS
   path highlights green and everything else dims. `CAROL@EXAMPLE.LOCAL` → "no confirmed path"
   (she only shares a group with BOB; that is a `[REVIEW]`, not a path).

Needs internet for the Cytoscape CDN; offline it falls back to the text Attack Paths list.

## Milestone 2 — live LDAP collection + modern edges (needs a DC)

No DC is available in this repo, so this is the live check to run on an HTB box:

```bash
python app.py        # Live LDAP tab: DC IP, user, password, (optional) LDAPS
# or CLI:
python main_full.py  # mode 2
```

Expect in the console: `Parsed N ACL edge(s) from nTSecurityDescriptor`. Then:
- `GenericAll/GenericWrite/WriteDacl/WriteOwner/ForceChangePassword` appear as ACL edges and,
  where they reach a high-value target, as confirmed `[PATH]` lines.
- **Shadow Credentials**: a `GenericWrite`/`GenericAll` over a user/computer shows a
  `[HIGH] Shadow Credentials ...` finding.
- **Remote access**: if you also scanned the host and WinRM 5985 / RDP 3389 is open, and the
  user is in Remote Management/Desktop Users, a `[HIGH] Remote access ...` finding appears.

If impacket is missing you'll see `impacket not installed — skipping raw ACL parsing`; the
membership/SPN/AdminCount edges still work.

### Kerberos / GSSAPI bind (NTLM-disabled DCs)

Some DCs disable NTLM and refuse a simple LDAP bind (e.g. HTB **Scrambled**, `scrm.local`).
Tick **Use Kerberos/GSSAPI** in the UI, or answer `y` to the Kerberos prompt in `main_full.py`.
It binds with your current Kerberos ticket instead of a password:

```bash
apt install python3-gssapi            # or: pip install 'ldap3[kerberos]'
echo "10.10.11.168 dc1.scrm.local" | sudo tee -a /etc/hosts   # FQDN must resolve
kinit ksimpson@SCRM.LOCAL             # get a TGT (password: ksimpson)
klist                                 # confirm a ticket is cached
```

Then in the LDAP tab: **DC = `dc1.scrm.local`** (the FQDN, *not* the IP — the `ldap/<fqdn>`
SPN must match), username `ksimpson@scrm.local`, password blank, **Kerberos ticked**.
Any valid domain user's ticket is enough to read LDAP; you do not need the kerberoast/
silver-ticket chain to exercise the analyser. A failed bind prints a hint (kinit done? FQDN?
gssapi installed?).

## Milestone 3 — network ↔ AD + NVD fix

- **Host linking (sample):** `attack.zip_computers` + `attack.link_hosts_to_ad` are covered by
  tests. Live, run `main_full.py` with a target that reverse-resolves to an AD computer name
  (e.g. a DC) — the **Scanned Hosts ↔ AD Computers** section links IP → computer with its open
  ports and CVEs, and lists unmatched IPs for review rather than guessing.
- **NVD cache fix:** `test_correlation.py::test_non_200_response_is_not_cached` proves an HTTP
  500 is never cached as "0 CVEs" (it was, for 7 days, before the fix).

## Not built (by scope decision)

Full ADCS ESC detection and dMSA / Bad Successor (Server 2025) were deferred — niche and not
verifiable without a live modern DC. The ACL and membership plumbing they'd build on is in place.
