# AD Attack Path Analyser

A cross-platform Active Directory attack-path analyser that reads an AD environment — from a SharpHound export or straight from a live domain controller — and works out how a low-privileged account could reach Domain Admin. For every path it shows the exact relationship behind each step and the single change that breaks it.

> **Authorised use only.** Run this against directories and hosts you own or are explicitly permitted to test. It performs authenticated LDAP reads and local scans; it does not exploit, crack, or move laterally.

![Attack graph](docs/screenshots/graph.png)
![Attack paths](docs/screenshots/paths.png)

## The problem

A vulnerability scanner tells you *a host has a CVE*. It rarely tells you what that gives an attacker next. In Active Directory the real risk is usually a **chain** of ordinary configuration — a help-desk user in a group nested into a group that can reset an admin's password — where no single object looks wrong on its own. This tool finds those chains and, for each one, shows the record that proves it and the fix.

## How it's different from just running BloodHound

BloodHound is excellent and this does not replace it. The focus here is narrower:

- **Evidence and a fix on every finding**, not just a graph to explore — each path cites its source record and the one relationship to remove.
- **Proof vs. coincidence.** It only claims a path when a real control relationship (a membership or a dangerous ACL right) links each step. Two accounts that merely *share* a group are reported as a `[REVIEW]` note, never as a path.
- **Standalone collection.** It reads a live DC directly over LDAP/LDAPS, including Kerberos/GSSAPI for NTLM-disabled DCs, so it doesn't need a separate collector — and it still accepts SharpHound ZIPs.
- **Network context.** It can fold nmap/CVE results onto the AD computer objects they belong to.

## Features

- **Interactive attack graph (Cytoscape).** Nodes coloured by type (user / group / high-value target), escalation edges solid, informational edges dashed. Click a node or edge for its source evidence and remediation; pick an "owned principal" to highlight confirmed paths from a foothold.
- **Evidence-backed paths** with a `[REVIEW]` category for shared-group situations that are not real paths.
- **Live LDAP / LDAPS collection**, with **Kerberos/GSSAPI** bind for DCs that refuse a simple bind, plus raw `nTSecurityDescriptor` ACL parsing (`GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `ForceChangePassword`) via impacket.
- **Modern escalation edges:** Shadow Credentials risk (`GenericWrite`/`GenericAll` over a user/computer), and remote-access edges (Remote Management/Desktop Users + an open WinRM 5985 / RDP 3389 port).
- **Network ↔ AD correlation:** matches scanned hosts to AD computer objects and attaches open ports and confirmed CVEs; unmatched hosts are surfaced for review, never guessed. CVE lookups run concurrently against the NVD API with a local cache (a failed lookup is never cached as "0 CVEs").
- **Concurrent, streaming web UI:** the nmap→CVE chain runs in parallel with the AD analysis (`asyncio`), and the browser fills in each result over Server-Sent Events as that stage finishes, instead of waiting for the whole run. The `/` page still works without JavaScript as a plain one-shot fallback.

## Install (Kali)

```bash
sudo apt update
sudo apt install -y python3-flask python3-nmap python3-ldap3 python3-requests \
                    python3-aiohttp python3-werkzeug python3-gssapi python3-impacket
```
`python3-gssapi` enables the Kerberos bind and `python3-impacket` enables raw ACL parsing. The tool runs without them — those features report themselves as unavailable.

## Usage

```bash
python3 app.py          # web UI at http://localhost:5000 (live-streaming results)
python3 main_full.py    # interactive CLI
# non-interactive, concurrent (scan+CVE in parallel with AD), prints each stage as it finishes:
python3 main_full.py --scan --target 10.0.0.0/24 --zip export.zip
python3 main_full.py --scan --dc-ip dc1.corp.local --kerberos --ldaps   # live LDAP instead of a ZIP
```

**SharpHound ZIP:** pick the ZIP tab, upload an export, Run. Try the included fictional sample:
```bash
python3 samples/make_sample_zip.py
```

**Live LDAP (Kerberos, for NTLM-disabled DCs):**
```bash
kinit user@REALM
KRB5CCNAME=/tmp/krb5cc_$(id -u) python3 app.py
```
In the Live LDAP tab use the DC **FQDN** (not the IP — the `ldap/<fqdn>` SPN must match), tick **Use LDAPS** and **Use Kerberos/GSSAPI**, leave the password blank, Run.

## Limitations (by design, and honest)

- **LDAP signing:** `ldap3` 2.9.1's GSSAPI is auth-only — it cannot sign/seal a plain-389 bind, so a hardened DC that demands a protected channel (`strongerAuthRequired`) needs **LDAPS**. For self-signed lab certs the tool relaxes TLS validation; point LDAPS only at DCs you trust.
- **Scope:** inputs are a selected local file, a selected DC, or a local scan. No exploitation, cracking, or lateral movement.
- **Not built yet:** full ADCS (ESC1–8) and dMSA detection are deferred.
- **Scale:** the inline graph falls back to a text list above ~150 nodes; verified end-to-end against a live medium-complexity DC, not enterprise scale.
- Identity is matched on display names, not SIDs, in the ZIP path.

## Tests

```bash
python3 -m pytest -v test_capstone.py test_attack_paths.py test_correlation.py test_modern_ad.py test_concurrency.py
```
51 tests: zip-slip and cross-run isolation, graph building, evidence-backed vs review paths, owned-principal pathfinding, ACL mask→rights mapping, Shadow-Cred and remote-access rules, host↔AD linking, the Kerberos vs simple bind selection, the NVD non-200 caching fix, and a deterministic check that the scan→CVE chain and the AD analysis actually run concurrently.

## Layout

```
app.py            Flask UI (graph + forms + route)
attack.py         relations, graph, confirmed/review paths, LDAP + ACL parsing
scanner.py        nmap wrapper
cve_lookup.py     NVD lookups + SQLite cache (concurrent)
orchestrator.py   runs scan→CVE concurrently with AD; feeds the SSE stream
main_full.py      CLI
samples/          fictional SharpHound sample + generator
docs/             design notes, testing guide, milestone write-ups
test_*.py         test suite
```

See `docs/` for the design notes and `docs/testing-milestones.md` for how to test each capability.

## Background

This started as my individual contribution to a four-person UTS capstone — a combined "Online Network Vulnerability Scanner" (MrScanMan) where I owned the Active Directory attack-path analyser. I built it against a Windows Server lab I deliberately misconfigured, then kept developing it on my own: the evidence-based path logic, the Cytoscape UI, Kerberos/LDAPS collection, raw ACL parsing, the network↔AD correlation, and the test suite came in that later phase and were validated against a live Hack The Box domain.

## License

MIT — see [LICENSE](LICENSE).
