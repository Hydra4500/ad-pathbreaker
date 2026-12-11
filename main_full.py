import sys
import argparse
from scanner import run_scan
from cve_lookup import search_cves
from attack import analyze_zip, analyze_ldap, remote_access_findings, zip_computers, link_hosts_to_ad
from orchestrator import run_concurrent

# ─────────────────────────────────────────────
# Port → service name (extended)
# ─────────────────────────────────────────────
AD_PORTS = {
    22:   "SSH",
    88:   "Kerberos",
    135:  "RPC",
    139:  "NetBIOS",
    389:  "LDAP",
    445:  "SMB",
    464:  "Kerberos Password Change",
    636:  "LDAPS",
    3268: "Global Catalog LDAP",
    3269: "Global Catalog LDAPS",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
}


def print_banner():
    print("=" * 60)
    print("  AD Attack Path Analyser — Cross-Platform Edition")
    print("  Supports: SharpHound ZIP  |  Live LDAP (Linux/Mac/Win)")
    print("=" * 60)


def choose_mode() -> str:
    print("\nInput mode:")
    print("  [1] SharpHound ZIP export")
    print("  [2] Live LDAP enumeration (cross-platform)")
    print("  [3] Skip AD analysis (network scan only)")

    while True:
        choice = input("\nSelect mode [1/2/3]: ").strip()
        if choice in ("1", "2", "3"):
            return choice
        print("    Invalid choice — enter 1, 2, or 3")


def run_ad_analysis(mode: str) -> tuple[list, bool, list]:
    """
    Dispatch to the correct analysis function based on mode.
    Returns (attack_paths, success_bool, computers) — computers is the AD
    computer list (ZIP mode) for network↔AD host linking, else [].

    Fix 6: LDAP failures are returned as success=False so main() can
           exit early rather than silently producing empty results.
    """
    if mode == "1":
        zip_path = input("Enter SharpHound ZIP file path: ").strip()
        paths = analyze_zip(zip_path)
        if paths is None:
            # analyze_zip returns None on hard failure (bad ZIP, no JSON)
            return [], False, []
        return paths, True, zip_computers(zip_path)

    if mode == "2":
        dc_ip    = input("Enter Domain Controller IP or FQDN:              ").strip()
        # Kerberos/GSSAPI: for NTLM-disabled DCs. kinit first; use the DC FQDN.
        use_kerberos = input(
            "Use Kerberos/GSSAPI (run kinit first)? [y/N]:    "
        ).strip().lower() == "y"
        username = input("Enter username (DOMAIN\\user or user@domain.com): ").strip()
        # With Kerberos the ticket cache carries auth, so no password is needed.
        password = "" if use_kerberos else input(
            "Enter password:                                   ").strip()
        base_dn  = input(
            "Enter base DN (leave blank for auto-detect):      "
        ).strip() or None
        # Task 3: optional LDAPS parity with the web UI; default N == plaintext 389.
        use_ldaps = input(
            "Use LDAPS (encrypted)? [y/N]:                     "
        ).strip().lower() == "y"

        # Fix 6: analyze_ldap returns (paths, False) on auth / connection failure
        paths, ok = analyze_ldap(dc_ip, username, password, base_dn, use_ldaps, use_kerberos)
        return paths, ok, []

    # mode == "3": skip AD analysis
    return [], True, []


def correlate_network_ad(scan_results: list, attack_paths: list) -> list:
    """
    Cross-reference open ports with AD attack paths to surface
    combined risk findings.
    """
    findings = []

    kerberos_open = any(r["port"] == 88  for r in scan_results)
    ldap_open     = any(r["port"] == 389 for r in scan_results)
    smb_open      = any(r["port"] == 445 for r in scan_results)
    ssh_open      = any(r["port"] == 22  for r in scan_results)

    kerberoastable = any("Kerberoasting" in p for p in attack_paths)
    acl_abuse      = any("ACL abuse"     in p for p in attack_paths)
    ntds_risk      = any("NTDS"          in p for p in attack_paths)
    reset_chain    = any("Reset-chain"   in p for p in attack_paths)
    da_path        = any("[PATH]"        in p for p in attack_paths)

    if kerberos_open and kerberoastable:
        findings.append(
            "[CRITICAL] Port 88 (Kerberos) open + Kerberoastable accounts detected "
            "→ remote TGS request possible without Windows tooling"
        )

    if ldap_open and (acl_abuse or da_path):
        findings.append(
            "[CRITICAL] Port 389 (LDAP) open + privilege escalation paths found "
            "→ attackers can enumerate and abuse AD remotely"
        )

    if smb_open and ntds_risk:
        findings.append(
            "[CRITICAL] Port 445 (SMB) open + Backup Operators detected "
            "→ remote NTDS.dit extraction via SMB may be possible"
        )

    if ssh_open and reset_chain:
        findings.append(
            "[HIGH] Port 22 (SSH) open + support-group reset chain detected "
            "→ lateral movement from Linux hosts into AD is feasible"
        )

    for r in scan_results:
        port = r["port"]
        if port in AD_PORTS:
            findings.append(
                f"[INFO] {r['host']} exposes {AD_PORTS[port]} (port {port}) "
                f"→ increased AD attack surface"
            )

    # Modern AD: remote-logon group membership + an open WinRM/RDP port.
    findings.extend(remote_access_findings(attack_paths, {r["port"] for r in scan_results}))

    return findings


def print_attack_paths(attack_paths: list):
    """Print paths grouped by severity label."""
    if not attack_paths:
        print("  No attack paths detected.")
        return

    for severity in ("[CRITICAL]", "[HIGH]", "[MEDIUM]", "[PATH]", "[REVIEW]", "[INFO]"):
        group = [p for p in attack_paths if p.startswith(severity)]
        if group:
            print(f"\n  — {severity} —")
            for path in group:
                print(f"  {path}")


def interactive_main():
    print_banner()

    # ── Network scan ─────────────────────────────────────────────
    target = input("\nEnter target IP or subnet: ").strip()
    scan_results = run_scan(target)

    print("\n\n=== Vulnerability Scan ===")
    cve_by_host: dict = {}
    for r in scan_results:
        identifier = r["identifier"]
        print(f"\nHost:    {r['host']}")
        print(f"Port:    {r['port']}")
        print(f"Service: {identifier}")

        # Task 1: pass the CPE so the CLI gets the same CPE-based matching
        # as the web UI; falls back to keyword search when cpe is absent.
        vulnerabilities = search_cves(identifier, r.get("cpe"))
        if vulnerabilities:
            print("Vulnerabilities Found:")
            for v in vulnerabilities:
                print(f"  {v['cve']} | CVSS: {v['score']} | {v['severity']}")
                cve_by_host.setdefault(r["host"], []).append(v["cve"])
        else:
            print("  No CVEs found.")

    # ── AD analysis ───────────────────────────────────────────────
    mode = choose_mode()
    attack_paths, ok, computers = run_ad_analysis(mode)

    # Fix 6: exit early on hard failure so we don't present misleading output
    if not ok:
        print("\n[!] AD analysis failed — check credentials / connectivity above.")
        print("[!] Skipping attack path and combined risk output.")
        sys.exit(1)

    print("\n\n=== Attack Path Analysis ===")
    print_attack_paths(attack_paths)

    # Owned/starting principal: filter the confirmed [PATH] lines (which already
    # start with the source principal) to just those reachable from a foothold.
    owned = input("\nOwned/starting principal (blank to skip): ").strip()
    if owned:
        forward = [p for p in attack_paths if p.startswith(f"[PATH] {owned} ")]
        print(f"\n  — Forward paths from {owned} —")
        print("\n".join(f"  {p}" for p in forward) if forward
              else f"  No confirmed path from {owned} to a high-privilege target.")

    # ── Network ↔ AD host linking ─────────────────────────────────
    if scan_results and computers:
        link = link_hosts_to_ad(scan_results, computers, cve_by_host)
        print("\n\n=== Scanned Hosts ↔ AD Computers ===")
        for h in link["linked"]:
            ports = ", ".join(str(p["port"]) for p in h["ports"])
            cves = ", ".join(h["cves"]) or "none"
            print(f"  [LINK] {h['ip']} = {h['computer']}  ports: {ports}  CVEs: {cves}")
        for h in link["unmatched"]:
            print(f"  [UNMATCHED] {h['ip']} ({h['reason']}) — surfaced for review, not guessed")

    # ── Combined risk analysis ────────────────────────────────────
    print("\n\n=== Combined Risk Analysis ===")
    combined = correlate_network_ad(scan_results, attack_paths)
    if combined:
        for finding in combined:
            print(f"  {finding}")
    else:
        print("  No combined risks identified.")

    print("\n[+] Analysis complete.")


# ─────────────────────────────────────────────
# Non-interactive concurrent mode (--scan)
# nmap→CVE runs in parallel with the AD analysis (see orchestrator.py),
# printing each stage as it finishes instead of strictly in order.
# ─────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main_full.py",
        description="AD attack path analyser — interactive by default, or a "
                    "non-interactive concurrent run with --scan.")
    p.add_argument("--scan", action="store_true",
                   help="run non-interactively; scan+CVE run concurrently with AD analysis")
    p.add_argument("--target", help="nmap target IP/subnet (optional)")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--zip", help="SharpHound ZIP export (AD via ZIP)")
    src.add_argument("--dc-ip", dest="dc_ip", help="Domain Controller IP/FQDN (AD via live LDAP)")
    p.add_argument("--username", help="LDAP username")
    p.add_argument("--password", help="LDAP password (omit when using --kerberos)")
    p.add_argument("--base-dn", dest="base_dn", help="LDAP base DN (blank = auto-detect)")
    p.add_argument("--ldaps", action="store_true", help="use LDAPS (TLS on 636)")
    p.add_argument("--kerberos", action="store_true",
                   help="Kerberos/GSSAPI bind (run kinit first; use the DC FQDN)")
    return p


def run_full_scan_cli(args) -> int:
    print_banner()

    # Build the 0-arg AD callable from the flags.
    if args.zip:
        ad_fn = lambda: analyze_zip(args.zip)                         # -> list | None
    elif args.dc_ip:
        ad_fn = lambda: analyze_ldap(args.dc_ip, args.username or "", args.password or "",
                                     args.base_dn, args.ldaps, args.kerberos)  # -> (paths, ok)
    else:
        ad_fn = None

    def on_event(name, payload):
        if name == "scan":
            print(f"[+] Network scan complete — {len(payload)} open port(s)")
        elif name == "cve":
            print(f"[+] CVE lookup complete — {len(payload)} CVE finding(s)")
        elif name == "ad":
            print("[+] AD analysis complete")
        elif name == "scan_error":
            print(f"[!] {payload}")

    print("\n[*] Running network scan + CVE lookup concurrently with AD analysis...\n")
    result = run_concurrent(args.target or "", ad_fn, on_event)

    scan_results = result["scan"]
    cve_results = result["cve"]
    ad_raw = result["ad"]

    # Normalise: analyze_ldap returns (paths, ok); analyze_zip returns list|None.
    if ad_raw is None:
        attack_paths, ad_ok = [], True
    elif isinstance(ad_raw, tuple):
        attack_paths, ad_ok = (ad_raw[0] or []), ad_raw[1]
    else:
        attack_paths, ad_ok = (ad_raw or []), (ad_raw is not None)

    if result["error"]:
        print(f"\n[!] {result['error']}")
    if ad_fn is not None and not ad_ok:
        print("[!] AD analysis failed — check the ZIP / credentials / connectivity.")

    print("\n\n=== Network Scan ===")
    for r in scan_results:
        print(f"  {r['host']}:{r['port']}  {r['identifier']}")
    if not scan_results:
        print("  (no scan target, or no open ports)")

    print("\n=== CVE Vulnerabilities ===")
    for line in cve_results:
        print(f"  {line}")
    if not cve_results:
        print("  (none)")

    print("\n=== Attack Path Analysis ===")
    print_attack_paths(attack_paths)

    print("\n\n=== Combined Risk Analysis ===")
    combined = correlate_network_ad(scan_results, attack_paths)
    if combined:
        for finding in combined:
            print(f"  {finding}")
    else:
        print("  No combined risks identified.")

    print("\n[+] Analysis complete.")
    return 0


def main():
    args = build_parser().parse_args()
    if args.scan:
        sys.exit(run_full_scan_cli(args))
    interactive_main()


if __name__ == "__main__":
    main()
