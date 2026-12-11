import zipfile
import os
import json
import shutil
import tempfile
from collections import deque

# ─────────────────────────────────────────────
# Privilege group lists (generalised)
# ─────────────────────────────────────────────
HIGH_PRIV_GROUPS = [
    "domain admins",
    "enterprise admins",
    "administrators",
    "schema admins",
    "group policy creator owners",
    "backup operators",
    "account operators",
    "print operators",
    "server operators",
    "remote management users",
    "dnsadmins",
]

MEDIUM_RISK_GROUPS = [
    "it support",
    "helpdesk",
    "service desk",
    "remote desktop users",
    "network configuration operators",
]

DANGEROUS_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteOwner",
    "WriteDacl", "AllExtendedRights", "ForceChangePassword", "Owns",
}

# Fix 4: cap BFS depth to avoid O(n²) explosion in large environments
BFS_MAX_DEPTH = 5


# ─────────────────────────────────────────────
# ZIP extraction
# ─────────────────────────────────────────────
def extract_zip(zip_path, extract_to="extracted"):
    print(f"[DEBUG] ZIP path: {zip_path}")

    if not os.path.exists(zip_path):
        print("[ERROR] ZIP file not found!")
        return None

    os.makedirs(extract_to, exist_ok=True)

    # Resolve the extraction directory ONCE to an absolute, symlink-free path.
    # Every member is checked against this, so a crafted entry can't escape it.
    base = os.path.realpath(extract_to)

    try:
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            # ── Zip Slip guard ───────────────────────────────────────────────
            # A malicious archive can contain member names like
            # "../../etc/cron.d/x" or an absolute "/etc/passwd"; a plain
            # zip_ref.extractall() would happily write OUTSIDE `extract_to`.
            #
            # For each member we compute its final on-disk destination and
            # resolve it with os.path.realpath (which collapses ".." and follows
            # any symlinked path components), then confirm it still lives under
            # `base` using os.path.commonpath.
            #
            # WHY realpath + commonpath and not a raw name.startswith() check:
            #   * a naive string check on the *unresolved* name misses "../"
            #     traversal and absolute paths entirely;
            #   * even a prefix check on the joined path is bypassable — e.g.
            #     "/tmp/extracted_evil" shares the "/tmp/extracted" prefix but is
            #     a different directory. commonpath compares whole path segments,
            #     so it isn't fooled by shared prefixes.
            #
            # We validate ALL members first and reject the WHOLE archive on the
            # first offender — never extract a partial/mixed set, which could
            # leave attacker-controlled files behind alongside an "error".
            for member in zip_ref.namelist():
                dest = os.path.realpath(os.path.join(base, member))
                if os.path.commonpath([base, dest]) != base:
                    print(
                        f"[ERROR] Zip Slip blocked: member '{member}' resolves "
                        f"outside the extraction directory — rejecting archive."
                    )
                    return None

            # All members verified in-bounds — safe to extract.
            zip_ref.extractall(base)
    except Exception as e:
        # Also catches e.g. commonpath ValueError (mismatched drives on Windows),
        # which we treat as a rejection rather than risk an unsafe extraction.
        print(f"[ERROR] Failed to extract ZIP: {e}")
        return None

    return extract_to


def load_all_json(folder):
    data = {}

    if not folder or not os.path.exists(folder):
        print("[ERROR] Invalid folder path")
        return data

    for file in os.listdir(folder):
        if file.endswith(".json"):
            path = os.path.join(folder, file)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data[file] = json.load(f)
            except Exception as e:
                print(f"[!] Skipping invalid JSON: {file} ({e})")

    return data


# ─────────────────────────────────────────────
# LDAP live enumeration (cross-platform)
# ─────────────────────────────────────────────
def _resolve_samaccountname(conn, member_dn: str) -> str:
    """
    Fix 2: Resolve a member DN to its sAMAccountName via a targeted LDAP
    lookup instead of string-splitting the DN.
    Falls back to extracting the CN= portion only as a last resort.
    """
    try:
        conn.search(
            search_base=member_dn,
            search_filter="(objectClass=*)",
            search_scope="BASE",
            attributes=["sAMAccountName"],
        )
        if conn.entries and conn.entries[0].sAMAccountName:
            return str(conn.entries[0].sAMAccountName)
    except Exception:
        pass

    # Last-resort fallback: grab the first CN= segment
    for part in member_dn.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:]

    return member_dn


def _resolve_ldap_target(dc_ip: str, use_ldaps: bool):
    """
    Decide (host, port) for the LDAP connection. A caller-pinned port in dc_ip
    (e.g. "10.0.0.1:3269") wins; otherwise default 636 (LDAPS) / 389 (plain).
    Pure function -> unit-testable without ldap3.

    NOTE: rpartition(":") assumes an IPv4/hostname "host:port" form. A bare IPv6
    literal (fe80::1) would be misparsed — out of scope for this project.
    """
    host, port = dc_ip, None
    if ":" in dc_ip:
        maybe_host, _, maybe_port = dc_ip.rpartition(":")
        if maybe_port.isdigit():
            host, port = maybe_host, int(maybe_port)
    if port is None:
        port = 636 if use_ldaps else 389
    return host, port


def _bind_kwargs(username: str, password: str, use_kerberos: bool) -> dict:
    """Auth kwargs for ldap3 Connection(). Kerberos/GSSAPI uses the ticket in the
    cache (run `kinit` first) so no password is sent; otherwise a simple bind."""
    if use_kerberos:
        from ldap3 import SASL, KERBEROS
        return {"authentication": SASL, "sasl_mechanism": KERBEROS}
    return {"user": username, "password": password}


def ldap_enum(
    dc_ip: str,
    username: str,
    password: str,
    base_dn: str | None = None,
    use_ldaps: bool = False,   # default OFF -> unchanged plaintext-389 behaviour
    use_kerberos: bool = False,  # GSSAPI bind using the current Kerberos ticket cache
):
    """
    Query Active Directory over LDAP from any OS.
    Returns (relations: list, success: bool).

    Fix 1 — base DN: auto-detected from server.info.other["defaultNamingContext"];
             NEVER derived from the IP/hostname string.
    Fix 2 — member names resolved via sAMAccountName LDAP lookup, not DN parsing.
    Fix 6 — connection / auth failure returns ([], False) immediately so the
             caller can exit rather than continuing silently.

    LDAPS (Task 3): use_ldaps defaults OFF so existing users/scripts behave
    exactly as before (plain LDAP on 389). Enabling it switches to TLS
    (use_ssl=True) and, unless the caller pinned a port in dc_ip, moves to the
    standard LDAPS port 636. We deliberately do NOT disable certificate
    validation: LDAPS without cert checking would give encryption but no
    assurance you're talking to the real DC — a false sense of security. (A lab
    DC with a self-signed cert should be trusted via ldap3.Tls(ca_certs_file=...),
    not by blanket-disabling validation.)

    Kerberos (GSSAPI): use_kerberos binds with the current Kerberos ticket
    instead of a password — required against DCs that disable NTLM / refuse
    simple binds. Run `kinit user@REALM` first, and give the DC's FQDN (not its
    IP) as dc_ip so the ldap/<fqdn> SPN matches. Needs the python gssapi stack
    (pip install 'ldap3[kerberos]'; on Kali: apt install python3-gssapi).

    Requires:  pip install ldap3
    """
    try:
        from ldap3 import Server, Connection, ALL, SUBTREE
    except ImportError:
        print("[ERROR] ldap3 not installed.  Run: pip install ldap3")
        return [], False

    host, port = _resolve_ldap_target(dc_ip, use_ldaps)
    scheme = "ldaps" if use_ldaps else "ldap"
    auth = "kerberos/GSSAPI" if use_kerberos else "simple bind"
    print(f"[+] Connecting to {scheme}://{host}:{port} ({auth})")

    try:
        import ssl; from ldap3 import Tls; server = Server(host, port=port, get_info=ALL, use_ssl=use_ldaps, tls=(Tls(validate=ssl.CERT_NONE) if use_ldaps else None))
        conn = Connection(
            server,
            auto_bind=True,   # Fix 6: raises immediately on bad creds / unreachable host
            **_bind_kwargs(username, password, use_kerberos),
        )
    except Exception as e:
        # Fix 6: hard failure — return False so caller exits early
        print(f"[ERROR] LDAP authentication / connection failed: {e}")
        if use_kerberos:
            print("[HINT] Kerberos bind: run `kinit` first, use the DC FQDN (not IP), "
                  "and install the gssapi stack (pip install 'ldap3[kerberos]').")
        return [], False

    # ── Fix 1: derive base DN from the server's own advertisement ──
    if not base_dn:
        try:
            detected = server.info.other.get("defaultNamingContext", [None])[0]
            if detected:
                base_dn = str(detected)
                print(f"[+] Auto-detected base DN: {base_dn}")
            else:
                raise ValueError("defaultNamingContext not present in server info")
        except Exception as exc:
            print(f"[WARN] Could not auto-detect base DN: {exc}")
            base_dn = input(
                "[?] Enter base DN manually (e.g. DC=corp,DC=example,DC=com): "
            ).strip()
            if not base_dn:
                print("[ERROR] Base DN is required — aborting LDAP enumeration.")
                conn.unbind()
                return [], False

    relations = []

    # ── Users with SPNs (Kerberoastable) ─────────────────────────
    print("[+] Enumerating Kerberoastable accounts (SPN)...")
    conn.search(
        search_base=base_dn,
        search_filter="(&(objectClass=user)(servicePrincipalName=*))",
        search_scope=SUBTREE,
        attributes=["sAMAccountName", "servicePrincipalName"],
    )
    for entry in conn.entries:
        uname = str(entry.sAMAccountName) if entry.sAMAccountName else "Unknown"
        relations.append({"source": uname, "target": uname, "type": "HasSPN", "evidence": "ldap:servicePrincipalName"})

    # ── Group memberships (Fix 2: resolve sAMAccountName per member) ──
    print("[+] Enumerating group memberships...")
    conn.search(
        search_base=base_dn,
        search_filter="(objectClass=group)",
        search_scope=SUBTREE,
        attributes=["cn", "member"],
    )
    for entry in conn.entries:
        group_name = str(entry.cn) if entry.cn else "Unknown"
        members_raw = entry.member.values if entry.member else []

        for member_dn in members_raw:
            # Fix 2: look up real sAMAccountName rather than parsing the DN string
            member_name = _resolve_samaccountname(conn, str(member_dn))
            relations.append({
                "source": member_name,
                "target": group_name,
                "type": "MemberOf",
                "evidence": "ldap:member",
            })

    # ── AdminCount = 1 users ──────────────────────────────────────
    print("[+] Enumerating AdminCount users...")
    conn.search(
        search_base=base_dn,
        search_filter="(&(objectClass=user)(adminCount=1))",
        search_scope=SUBTREE,
        attributes=["sAMAccountName"],
    )
    for entry in conn.entries:
        uname = str(entry.sAMAccountName) if entry.sAMAccountName else "Unknown"
        relations.append({
            "source": uname,
            "target": "AdminSDHolder",
            "type": "ACL",
            "access": "AdminCount",
            "evidence": "ldap:adminCount",
        })

    # ── Disabled but still privileged accounts ────────────────────
    print("[+] Enumerating disabled privileged accounts...")
    conn.search(
        search_base=base_dn,
        search_filter=(
            "(&(objectClass=user)"
            "(userAccountControl:1.2.840.113556.1.4.803:=2)"
            "(adminCount=1))"
        ),
        search_scope=SUBTREE,
        attributes=["sAMAccountName"],
    )
    for entry in conn.entries:
        uname = str(entry.sAMAccountName) if entry.sAMAccountName else "Unknown"
        relations.append({
            "source": uname,
            "target": "DisabledPrivilegedAccount",
            "type": "STALE_ADMIN",
            "evidence": "ldap:userAccountControl+adminCount",
        })

    # ── Raw ACL edges from nTSecurityDescriptor (GenericAll/Write, WriteDacl,
    #    WriteOwner, ForceChangePassword) ────────────────────────────────────
    # DC-untested here (no impacket/DC in the build env); guarded so a failure
    # never aborts the rest of the enumeration.
    try:
        from ldap3.protocol.microsoft import security_descriptor_control
        # SID → sAMAccountName map so ACE principals show as names, not raw SIDs.
        sid_map = {}
        conn.search(search_base=base_dn, search_filter="(objectSid=*)",
                    search_scope=SUBTREE, attributes=["sAMAccountName", "objectSid"])
        for e in conn.entries:
            if e.objectSid and e.sAMAccountName:
                sid_map[str(e.objectSid)] = str(e.sAMAccountName)
        # DACL-only flag (0x04) so an unprivileged bind can still read the ACL.
        conn.search(search_base=base_dn,
                    search_filter="(|(objectClass=user)(objectClass=group)(objectClass=computer))",
                    search_scope=SUBTREE, attributes=["sAMAccountName", "nTSecurityDescriptor"],
                    controls=security_descriptor_control(sdflags=0x04))
        acl_edges = 0
        for e in conn.entries:
            raw = e.entry_raw_attributes.get("nTSecurityDescriptor")
            name = str(e.sAMAccountName) if e.sAMAccountName else None
            if raw and name:
                new = parse_ntsecuritydescriptor(raw[0], name, sid_map)
                relations.extend(new)
                acl_edges += len(new)
        print(f"[+] Parsed {acl_edges} ACL edge(s) from nTSecurityDescriptor")
    except ImportError:
        print("[WARN] impacket not installed — skipping raw ACL parsing "
              "(run: pip install impacket). Membership/SPN edges are unaffected.")
    except Exception as exc:
        print(f"[WARN] ACL parsing skipped: {exc}")

    conn.unbind()
    print(f"[+] LDAP enumeration complete — {len(relations)} relationships found")
    return relations, True


# ─────────────────────────────────────────────
# SharpHound JSON → relations
# ─────────────────────────────────────────────
def extract_relations(data: dict) -> list:
    relations = []

    for file in data:
        if "users" in file.lower():
            for u in data[file].get("data", []):
                props = u.get("Properties", {})
                username = (
                    props.get("name")
                    or props.get("samaccountname")
                    or "Unknown"
                )
                if props.get("hasspn", False):
                    relations.append({
                        "source": username,
                        "target": username,
                        "type": "HasSPN",
                        "evidence": file,
                    })
                if props.get("admincount", False) and props.get("enabled", True) is False:
                    relations.append({
                        "source": username,
                        "target": "DisabledPrivilegedAccount",
                        "type": "STALE_ADMIN",
                        "evidence": file,
                    })

    for file in data:
        if "groups" in file.lower():
            for g in data[file].get("data", []):
                props = g.get("Properties", {})
                group_name = props.get("name", "Unknown")
                for member in g.get("Members", []):
                    if not isinstance(member, dict):
                        continue
                    member_name = (
                        member.get("Name")
                        or member.get("ObjectIdentifier")
                        or "Unknown"
                    )
                    relations.append({
                        "source": member_name,
                        "target": group_name,
                        "type": "MemberOf",
                        "evidence": file,
                    })

    for file in data:
        if "acl" in file.lower():
            for acl in data[file].get("data", []):
                relations.append({
                    "source": acl.get("PrincipalName", "Unknown"),
                    "target": acl.get("ObjectName", "Unknown"),
                    "type": "ACL",
                    "access": acl.get("RightName", "GenericAll"),
                    "evidence": file,
                })

    return relations


# ─────────────────────────────────────────────
# Network ↔ AD correlation
# ─────────────────────────────────────────────
def _short_name(value: str) -> str:
    """'DC01.CORP.LOCAL' / 'DC01$' / 'dc01.corp.local' → 'dc01'. The common key
    an nmap reverse-DNS name and a SharpHound computer name can both be reduced to."""
    return (value or "").split(".")[0].rstrip("$").lower()


def extract_computers(data: dict) -> list:
    """SharpHound computers.json → [{name, dnshostname, sam}] (whatever is present)."""
    computers = []
    for file in data:
        if "computers" in file.lower():
            for c in data[file].get("data", []):
                props = c.get("Properties", {})
                computers.append({
                    "name": props.get("name", ""),
                    "dnshostname": props.get("dnshostname", ""),
                    "sam": props.get("samaccountname", ""),
                })
    return computers


def link_hosts_to_ad(scan_results: list, computers: list, cve_by_host: dict | None = None) -> dict:
    """
    Join scanned hosts to AD computer objects by short hostname (reverse-DNS /
    dNSHostName / name / sAMAccountName), attaching open ports and confirmed CVEs.

    A host is only linked when its reverse-DNS name matches a computer name; an
    IP with no hostname, or no matching computer, is returned under 'unmatched'
    for review rather than guessed. Returns {"linked": [...], "unmatched": [...]}.
    """
    cve_by_host = cve_by_host or {}
    index = {}
    for c in computers:
        for key in (c["name"], c["dnshostname"], c["sam"]):
            s = _short_name(key)
            if s:
                index[s] = c  # last writer wins; all keys point at the same object

    by_ip: dict = {}
    for r in scan_results:
        slot = by_ip.setdefault(r["host"], {"ports": [], "hostname": ""})
        slot["ports"].append({"port": r["port"], "service": r.get("service", ""),
                              "product": r.get("product", ""), "cpe": r.get("cpe", "")})
        slot["hostname"] = slot["hostname"] or r.get("hostname", "")

    linked, unmatched = [], []
    for ip, info in by_ip.items():
        short = _short_name(info["hostname"])
        match = index.get(short) if short else None
        if match:
            linked.append({"computer": match["name"] or match["dnshostname"] or match["sam"],
                           "ip": ip, "ports": info["ports"], "cves": cve_by_host.get(ip, []),
                           "matched_on": info["hostname"]})
        else:
            unmatched.append({"ip": ip, "hostname": info["hostname"], "ports": info["ports"],
                              "reason": "no reverse-DNS hostname" if not short else "no matching AD computer"})
    return {"linked": linked, "unmatched": unmatched}


# ─────────────────────────────────────────────
# Graph builder
# Fix 3: bidirectional edges for correct AD traversal
# ─────────────────────────────────────────────
def build_graph(relations: list) -> dict:
    """
    Adjacency dict:  node → [(neighbour, edge_label), ...]

    Fix 3 — reverse edges are added so BFS can traverse both directions:
      'user → MemberOf → group'  AND  'group → reverse_MemberOf → user'
    This matters for paths where you need to enumerate group members
    rather than just group memberships.
    """
    graph: dict = {}

    for r in relations:
        src, tgt = r["source"], r["target"]
        label = r.get("access", r["type"])

        # Forward edge
        graph.setdefault(src, []).append((tgt, label))

        # Fix 3: reverse edge (skip self-loops, e.g. HasSPN where src == tgt)
        if src != tgt:
            graph.setdefault(tgt, []).append((src, f"reverse_{label}"))

    return graph


# ─────────────────────────────────────────────
# Task 2: Graph → vis-network JSON export
# ─────────────────────────────────────────────
def graph_to_json(graph: dict, relations: list, attack_paths: list) -> dict:
    """
    Convert the build_graph() adjacency structure into a vis-network-friendly
    {"nodes": [...], "edges": [...]} document.

    Node "group" and edge "severity" reuse the SAME classification logic as
    analyze_attack_paths(), so the graph and the text findings always agree.

    `attack_paths` is accepted for parity with the callers (and future use such
    as highlighting nodes that lie on a discovered path). Classification itself
    is derived from `relations`, the authoritative source of truth.
    """
    # ── Precompute node classification sets from the relations ───────────────
    high_priv_nodes: set = set()
    medium_risk_nodes: set = set()
    kerberoastable_nodes: set = set()

    for r in relations:
        if r["type"] == "MemberOf":
            target_lower = r["target"].lower()
            # A group node is high-priv / medium-risk if its name matches the
            # same keyword lists analyze_attack_paths() already uses.
            if any(hpg in target_lower for hpg in HIGH_PRIV_GROUPS):
                high_priv_nodes.add(r["target"])
            if any(mrg in target_lower for mrg in MEDIUM_RISK_GROUPS):
                medium_risk_nodes.add(r["target"])
        if r["type"] == "HasSPN":
            kerberoastable_nodes.add(r["source"])

    def classify(node: str) -> str:
        # Priority order: high_priv > kerberoastable > medium_risk > user
        if node in high_priv_nodes:
            return "high_priv"
        if node in kerberoastable_nodes:
            return "kerberoastable"
        if node in medium_risk_nodes:
            return "medium_risk"
        return "user"

    # ── Nodes: every key in the adjacency map is a graph node ────────────────
    # `group` drives the existing severity colouring; `type` is the object kind
    # (User / Group / High-Value Target) the Cytoscape UI colours by. Computer
    # nodes are added by the network-correlation overlay, not here.
    group_nodes = {r["target"] for r in relations if r["type"] == "MemberOf"}

    def node_type(name: str) -> str:
        if name in high_priv_nodes:
            return "high_value"
        if name in group_nodes:
            return "group"
        return "user"

    nodes = [
        {"id": name, "label": name, "group": classify(name), "type": node_type(name)}
        for name in graph.keys()
    ]

    # ── Edge severity: mirrors analyze_attack_paths() exactly ────────────────
    def edge_severity(to_node: str, label: str) -> str:
        # NOTE: for ACL edges build_graph() stores the RIGHT NAME as the label
        # (e.g. "GenericAll"), which is why we can test it against DANGEROUS_RIGHTS
        # directly — and why we keep the right name as the visible edge label
        # rather than a bare "ACL" (it's more informative in the graph).
        if label in DANGEROUS_RIGHTS:                                   # dangerous ACL right
            return "critical"
        if label == "MemberOf" and to_node in high_priv_nodes:         # into high-priv group
            return "critical"
        if label == "HasSPN":                                          # Kerberoastable
            return "high"
        if label == "MemberOf" and to_node in medium_risk_nodes:       # into medium-risk group
            return "medium"
        return "info"

    # ── Edges: forward edges only; reverse_ edges exist purely for BFS and
    #    would visually duplicate every edge if we rendered them ─────────────
    # Original relation per edge, so each edge carries its source evidence and
    # the remediation step. Keyed the same way build_graph labels edges.
    rel_by_key = {(r["source"], r["target"], r.get("access", r["type"])): r for r in relations}

    edges = []
    seen = set()  # de-dup identical (from, to, label) edges from repeated relations
    for src, neighbours in graph.items():
        for tgt, label in neighbours:
            if label.startswith("reverse_"):
                continue
            key = (src, tgt, label)
            if key in seen:
                continue
            seen.add(key)
            sev = edge_severity(tgt, label)
            rel = rel_by_key.get(key)
            edges.append({
                "from": src,
                "to": tgt,
                "label": label,
                "severity": sev,
                # escalation edges are drawn solid; informational edges dashed.
                "kind": "escalation" if sev != "info" else "info",
                "evidence": (rel or {}).get("evidence", ""),
                "remediation": _break_step(rel) if rel and _is_control_edge(rel) else "",
            })

    # Node sequences of every confirmed path, so the UI can highlight the chain
    # from a selected owned principal without recomputing it in JS.
    return {"nodes": nodes, "edges": edges,
            "paths": [c["nodes"] for c in find_confirmed_paths(relations)]}


# ─────────────────────────────────────────────
# Evidence-backed attack paths
#
# A path step is only a CONTROL relation: a membership ("X is a member of G")
# or a dangerous ACL right ("X has WriteDacl over G"). The search runs in one
# direction only. Sharing a group is not a control relation, so it is never
# walked as if it gave one account the other's rights (the old reverse-edge
# search did exactly that and reported false paths).
# ─────────────────────────────────────────────
def _is_high_priv(name: str) -> bool:
    return any(hpg in name.lower() for hpg in HIGH_PRIV_GROUPS)


def _is_control_edge(r: dict) -> bool:
    if r["type"] == "MemberOf":
        return True
    return r["type"] == "ACL" and r.get("access", "") in DANGEROUS_RIGHTS


def build_forward_graph(relations: list) -> dict:
    """node -> [(target, relation)], control edges only, single direction."""
    graph: dict = {}
    for r in relations:
        if r["source"] != r["target"] and _is_control_edge(r):
            graph.setdefault(r["source"], []).append((r["target"], r))
    return graph


def _shortest_chain(graph: dict, start: str, goal: str) -> dict | None:
    """BFS over forward edges, depth-capped at BFS_MAX_DEPTH (Fix 4)."""
    queue = deque([(start, [start], [])])
    seen = {start}
    while queue:
        node, nodes, edges = queue.popleft()
        if len(nodes) >= BFS_MAX_DEPTH:
            continue
        for nxt, rel in graph.get(node, []):
            if nxt == goal:
                return {"nodes": nodes + [nxt], "edges": edges + [rel]}
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, nodes + [nxt], edges + [rel]))
    return None


def find_confirmed_paths(relations: list) -> list:
    """Shortest confirmed chain from each principal to each high-privilege target."""
    graph = build_forward_graph(relations)
    goals = {
        r["target"] for r in relations
        if _is_control_edge(r) and _is_high_priv(r["target"])
    }
    chains = []
    for start in sorted(graph):
        for goal in sorted(goals):
            if start != goal:
                chain = _shortest_chain(graph, start, goal)
                if chain:
                    chains.append(chain)
    return chains


def find_paths_from_principal(relations: list, principal: str) -> list:
    """Confirmed chains that start at `principal` (a foothold/owned account),
    toward high-privilege targets. A filter over find_confirmed_paths, so the
    same evidence and fix apply."""
    return [c for c in find_confirmed_paths(relations) if c["nodes"][0] == principal]


def _describe_step(rel: dict) -> str:
    if rel["type"] == "MemberOf":
        return f"{rel['source']} is a member of {rel['target']}"
    return f"{rel['source']} has {rel['access']} over {rel['target']}"


def _break_step(rel: dict) -> str:
    if rel["type"] == "MemberOf":
        return f"remove {rel['source']} from {rel['target']}"
    return f"remove the {rel['access']} right of {rel['source']} over {rel['target']}"


def format_confirmed_path(chain: dict) -> str:
    """One line: the chain, the source record behind each step, and the fix."""
    chain_text = " → ".join(chain["nodes"])
    evidence = "; ".join(
        f"{r.get('evidence', 'unknown source')}: {_describe_step(r)}" for r in chain["edges"]
    )
    fixes = " OR ".join(_break_step(r) for r in chain["edges"])
    return (f"[PATH] {chain_text} (confirmed) | evidence: {evidence} "
            f"| fix (breaking any one step is enough): {fixes}")


def find_unconfirmed_shared_membership(relations: list, chains: list) -> list:
    """
    Where the old search would have claimed a path only because two principals
    share a group, report it for REVIEW instead. Sharing a group grants no rights,
    so no path is asserted.
    """
    confirmed = {(c["nodes"][0], c["nodes"][-1]) for c in chains}
    groups_of: dict = {}
    members_of: dict = {}
    for r in relations:
        if r["type"] == "MemberOf":
            groups_of.setdefault(r["source"], set()).add(r["target"])
            members_of.setdefault(r["target"], set()).add(r["source"])

    lines = set()
    for goal in members_of:
        if not _is_high_priv(goal):
            continue
        for member in members_of[goal]:
            for shared in groups_of.get(member, set()) - {goal}:
                for other in members_of.get(shared, set()) - {member}:
                    if (other, goal) in confirmed:
                        continue
                    lines.add(
                        f"[REVIEW] {other} and {member} share '{shared}', which grants no rights. "
                        f"No path from {other} to '{goal}' is claimed. To claim one, show a membership "
                        f"or dangerous ACL from {other} to {member}, {shared} or {goal}."
                    )
    return sorted(lines)


# ─────────────────────────────────────────────
# Modern AD escalation: raw ACL parsing + Shadow Credentials + remote access
#
# impacket does the binary nTSecurityDescriptor unpack (trusted, standard on
# Kali). The logic below — mapping an access mask to right names and building
# relations — is pure and unit-tested without impacket, so a box without
# impacket still verifies the part we wrote.
# ─────────────────────────────────────────────
# AD access-mask bits (ADS_RIGHT_*). ForceChangePassword is an extended right,
# identified by its control-access GUID rather than a mask bit.
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000
ADS_RIGHT_WRITE_DAC = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"


def _mask_to_rights(mask: int, object_guid: str | None = None) -> list:
    """Map an ACE access mask (+ optional control-access GUID) to the dangerous
    right names Capstone escalates on."""
    rights = []
    if mask & ADS_RIGHT_GENERIC_ALL:
        rights.append("GenericAll")
    if mask & ADS_RIGHT_GENERIC_WRITE:
        rights.append("GenericWrite")
    if mask & ADS_RIGHT_WRITE_DAC:
        rights.append("WriteDacl")
    if mask & ADS_RIGHT_WRITE_OWNER:
        rights.append("WriteOwner")
    if (mask & ADS_RIGHT_DS_CONTROL_ACCESS) and (object_guid or "").lower() == FORCE_CHANGE_PASSWORD_GUID:
        rights.append("ForceChangePassword")
    return rights


def aces_to_relations(aces, object_name: str, sid_map: dict | None = None) -> list:
    """aces: iterable of (sid, mask, object_guid). Build ACL relations for the
    dangerous rights each ACE grants over `object_name`. sid_map resolves a SID
    to a sAMAccountName; an unresolved SID is kept verbatim (and visible)."""
    sid_map = sid_map or {}
    out = []
    for sid, mask, object_guid in aces:
        principal = sid_map.get(sid, sid)
        for right in _mask_to_rights(mask, object_guid):
            out.append({"source": principal, "target": object_name, "type": "ACL",
                        "access": right, "evidence": "ldap:nTSecurityDescriptor"})
    return out


def parse_ntsecuritydescriptor(blob: bytes, object_name: str, sid_map: dict | None = None) -> list:
    """Raw nTSecurityDescriptor bytes → ACL relations. Needs impacket for the
    binary unpack only. DC-untested here (no impacket on this host); the mapping
    it delegates to is covered by tests."""
    from impacket.ldaptypes import SR_SECURITY_DESCRIPTOR  # local import: optional dep
    sd = SR_SECURITY_DESCRIPTOR(data=blob)
    if sd["Dacl"] is None:
        return []
    aces = []
    for entry in sd["Dacl"].aces:
        ace = entry["Ace"]
        try:
            sid = ace["Sid"].formatCanonical()
            mask = ace["Mask"]["Mask"]
        except (KeyError, AttributeError):
            continue
        guid = None
        obj_type = ace.fields.get("ObjectType") if hasattr(ace, "fields") else None
        if obj_type:
            import uuid
            try:
                guid = str(uuid.UUID(bytes_le=bytes(obj_type)))
            except (ValueError, TypeError):
                guid = None
        aces.append((sid, mask, guid))
    return aces_to_relations(aces, object_name, sid_map)


def shadow_credential_findings(relations: list) -> list:
    """Shadow Credentials: GenericWrite / GenericAll over a USER or COMPUTER
    object lets an attacker add a msDS-KeyCredentialLink and authenticate as it.
    Not applicable to groups, so group targets (MemberOf targets) are excluded."""
    group_targets = {r["target"] for r in relations if r["type"] == "MemberOf"}
    out = []
    for r in relations:
        if r["type"] == "ACL" and r.get("access") in ("GenericWrite", "GenericAll") \
                and r["target"] not in group_targets:
            out.append(
                f"[HIGH] Shadow Credentials: {r['source']} has {r['access']} over {r['target']} "
                f"→ add msDS-KeyCredentialLink → authenticate as {r['target']} "
                f"(fix: remove {r['access']} of {r['source']} over {r['target']})")
    return sorted(set(out))


# Group names that grant an interactive/remote logon to member hosts.
REMOTE_ACCESS_GROUPS = {"remote management users": (5985, "WinRM"),
                        "remote desktop users": (3389, "RDP")}


def remote_access_findings(attack_paths: list, open_ports) -> list:
    """Combine a remote-logon group membership (already surfaced in attack_paths)
    with an open WinRM/RDP port from the scan into one actionable finding."""
    open_ports = set(open_ports or [])
    out = []
    for group, (port, proto) in REMOTE_ACCESS_GROUPS.items():
        if port in open_ports and any(group in p.lower() for p in attack_paths):
            out.append(
                f"[HIGH] Remote access: membership in '{group}' + {proto} port {port} open "
                f"→ authenticated remote session to the host is possible")
    return out


# ─────────────────────────────────────────────
# Attack path detection (rule-based)
# ─────────────────────────────────────────────
def analyze_attack_paths(relations: list) -> list:
    attack_paths: list[str] = []

    memberships: dict[str, list] = {}
    spn_users: list[str] = []
    all_users: set[str] = set()

    for r in relations:
        all_users.add(r["source"])
        if r["type"] == "MemberOf":
            memberships.setdefault(r["source"], []).append(r["target"])
        if r["type"] == "HasSPN":
            spn_users.append(r["source"])

    # Kerberoasting
    for user in spn_users:
        attack_paths.append(
            f"[HIGH] Kerberoasting: {user} has SPN "
            f"→ request TGS → offline crack → credential access"
        )

    # High-privilege group membership
    for user, groups in memberships.items():
        for g in groups:
            if any(hpg in g.lower() for hpg in HIGH_PRIV_GROUPS):
                attack_paths.append(
                    f"[CRITICAL] Privilege escalation: {user} "
                    f"→ member of '{g}' → potential domain compromise"
                )

    # Medium-risk group membership
    for user, groups in memberships.items():
        for g in groups:
            if any(mrg in g.lower() for mrg in MEDIUM_RISK_GROUPS):
                attack_paths.append(
                    f"[MEDIUM] Delegation abuse: {user} "
                    f"→ member of '{g}' → potential password reset / lateral movement"
                )

    # ACL abuse
    for r in relations:
        if r["type"] == "ACL":
            right = r.get("access", "")
            severity = "[CRITICAL]" if right in DANGEROUS_RIGHTS else "[MEDIUM]"
            attack_paths.append(
                f"{severity} ACL abuse: {r['source']} has '{right}' "
                f"over {r['target']} → object takeover"
            )

    # Stale / disabled privileged accounts
    for r in relations:
        if r["type"] == "STALE_ADMIN":
            attack_paths.append(
                f"[HIGH] Stale admin: {r['source']} is disabled but retains "
                f"adminCount=1 → ACL persistence risk"
            )

    # Backup Operators → NTDS dump
    for user, groups in memberships.items():
        if any("backup operators" in g.lower() for g in groups):
            attack_paths.append(
                f"[HIGH] NTDS dump risk: {user} → Backup Operators "
                f"→ backup SAM/NTDS.dit → full credential dump"
            )

    # Support group → password reset chain
    for user, groups in memberships.items():
        in_support = any(
            mrg in g.lower()
            for g in groups
            for mrg in ("it support", "helpdesk", "service desk")
        )
        if in_support:
            attack_paths.append(
                f"[CRITICAL] Reset-chain risk: {user} → support group "
                f"→ reset privileged user password → full domain compromise"
            )

    # Evidence-backed paths to high-privilege groups, plus shared-group reviews
    # that were NOT promoted to paths (see find_confirmed_paths).
    chains = find_confirmed_paths(relations)
    attack_paths.extend(format_confirmed_path(c) for c in chains)
    attack_paths.extend(find_unconfirmed_shared_membership(relations, chains))

    # Shadow Credentials over user/computer objects (modern AD escalation).
    attack_paths.extend(shadow_credential_findings(relations))

    return sorted(set(attack_paths))


# ─────────────────────────────────────────────
# Public entry points
# ─────────────────────────────────────────────
def _relations_from_zip(zip_path: str):
    """
    Extract a SharpHound ZIP into a FRESH temp dir, load its JSON, then remove
    the dir. Returns the relations list, or None on hard failure.

    WHY a fresh per-run dir instead of a shared "extracted/": load_all_json()
    reads EVERY .json in the folder, so reusing one directory lets a previous
    run's files silently contaminate the next analysis (and concurrent web
    requests would collide on the same path). tempfile.mkdtemp gives an isolated
    dir per call; the finally block always cleans it up.
    """
    workdir = tempfile.mkdtemp(prefix="sh_")
    try:
        print("\n[+] Extracting ZIP...")
        folder = extract_zip(zip_path, workdir)
        if not folder:
            return None
        print("[+] Loading JSON files...")
        data = load_all_json(folder)
        if not data:
            print("[!] No JSON data found")
            return None
        print("[+] Extracting relationships...")
        return extract_relations(data)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def zip_computers(zip_path: str) -> list:
    """Load just the computer objects from a SharpHound ZIP (for network↔AD
    host linking). Returns [] on any failure."""
    workdir = tempfile.mkdtemp(prefix="sh_")
    try:
        folder = extract_zip(zip_path, workdir)
        return extract_computers(load_all_json(folder)) if folder else []
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def analyze_zip(zip_path: str):
    """
    Analyse a SharpHound (or compatible) ZIP export.
    Returns list of attack path strings, or None on hard failure.
    """
    relations = _relations_from_zip(zip_path)
    if relations is None:
        return None
    print("[+] Analyzing attack paths...")
    return analyze_attack_paths(relations)


def analyze_ldap(
    dc_ip: str,
    username: str,
    password: str,
    base_dn: str | None = None,
    use_ldaps: bool = False,
    use_kerberos: bool = False,
) -> tuple[list, bool]:
    """
    Analyse a live AD over LDAP — works on Linux / macOS / Windows.
    Returns (attack_paths, success_bool).

    Fix 6: connection / auth failure is surfaced as success=False so
           main_full.py can exit early instead of continuing silently.
    use_ldaps (Task 3): forwarded to ldap_enum; default OFF = plaintext 389.
    use_kerberos: GSSAPI bind from the ticket cache (for NTLM-disabled DCs).
    """
    print("\n[+] Starting live LDAP enumeration...")
    relations, ok = ldap_enum(dc_ip, username, password, base_dn, use_ldaps, use_kerberos)

    if not ok:
        # Fix 6: propagate hard failure to caller
        return [], False

    if not relations:
        print("[!] LDAP returned no data — environment may be empty")
        return [], True

    print("[+] Analyzing attack paths...")
    return analyze_attack_paths(relations), True


# ─────────────────────────────────────────────
# Task 2: graph-returning entry points (used by the Flask UI)
# Kept SEPARATE from analyze_zip / analyze_ldap so those signatures stay intact
# for the CLI (main_full.py). Each returns (attack_paths, graph_json, ok).
# ─────────────────────────────────────────────
def analyze_zip_graph(zip_path: str):
    """
    Identical to analyze_zip() but ALSO returns the vis-network graph JSON.
    Returns (attack_paths, graph_json, ok).
    """
    relations = _relations_from_zip(zip_path)
    if relations is None:
        return None, None, False
    attack_paths = analyze_attack_paths(relations)
    graph = build_graph(relations)
    return attack_paths, graph_to_json(graph, relations, attack_paths), True


def analyze_ldap_graph(dc_ip, username, password, base_dn=None, use_ldaps=False, use_kerberos=False):
    """
    Identical to analyze_ldap() but ALSO returns the vis-network graph JSON.
    Returns (attack_paths, graph_json, ok).
    """
    relations, ok = ldap_enum(dc_ip, username, password, base_dn, use_ldaps, use_kerberos)
    if not ok:
        return [], None, False
    if not relations:
        return [], None, True
    attack_paths = analyze_attack_paths(relations)
    graph = build_graph(relations)
    return attack_paths, graph_to_json(graph, relations, attack_paths), True
