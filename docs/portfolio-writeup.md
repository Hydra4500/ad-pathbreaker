# AD Attack Path Analyser

**What it is:** a tool that reads an Active Directory environment — from a SharpHound export or straight from a live domain controller — and works out how a low-privileged account could reach Domain Admin, showing the exact relationship behind each step and the one change that breaks it.

**Status:** working and tested against a lab domain I built and a live Hack The Box machine. Some features are deliberately left for later (noted at the end). It began as my individual part of a university group project and I've kept developing it since.

## Why I built it

The project started as a four-person UTS capstone — a combined "Online Network Vulnerability Scanner" (we called it MrScanMan). A normal scanner tells you *this host has this CVE*, but not what that lets an attacker do next. In Active Directory the real risk is rarely a single box; it's the chain — a help-desk user in a group that is nested into a group that can reset an admin's password. I took on the part that found and explained those chains. To have anything to detect, I first stood up my own Windows Server domain and deliberately misconfigured it (extra group memberships, over-permissive ACLs, service accounts with SPNs); building the vulnerable environment myself was the fastest way to learn what the tool needed to look for.

## How it works

`attack.py` turns raw AD objects into relationships (user-to-group memberships, SPNs, ACL rights), builds a graph, and searches for paths from ordinary accounts to high-privilege groups, with rule-based checks for issues like Kerberoastable accounts on top. A Flask front end takes a SharpHound ZIP or a live DC and shows findings as an interactive graph plus a severity-grouped list, each with the source record it came from and a suggested fix.

## The parts I got wrong first, and fixed

- **The graph reported paths that weren't real.** My first path-finding followed group edges in both directions so it wouldn't miss anything — but then two users who merely *shared* a group showed up as a path between each other, a coincidence presented as an attack route. I rewrote it to only follow genuine control relationships (a membership, or a dangerous ACL right like `GenericAll`/`WriteDacl`), in one direction, and to report shared-group cases as a `[REVIEW]` note instead of a path. Telling proof from coincidence is the change I'm most glad I made.
- **It wasn't really standalone.** Early on it depended on SharpHound to collect and BloodHound to visualise. A teammate pointed out during a demo that this isn't standalone and that a CLI is hard to use — which is why I added live LDAP enumeration and built the web interface.
- **A real domain refused to talk to it.** Testing against the Hack The Box machine *Scrambled*, which disables NTLM, taught me the most. A plain bind was rejected, so I added Kerberos/GSSAPI auth from a ticket cache. Then the DC returned `strongerAuthRequired` — it wanted a signed channel — and I found the library I use (`ldap3` 2.9.1) only does Kerberos for authentication and can't seal a plain-389 connection, so I protected the channel with TLS (LDAPS) instead. Working that chain of errors through — simple bind → Kerberos → signing requirement → LDAPS — taught me more about AD authentication than reading would have.

## What's done and what isn't

**Done:** SharpHound ZIP and live LDAP/LDAPS collection; Kerberos/GSSAPI bind; raw `nTSecurityDescriptor` ACL parsing via impacket; evidence-and-remediation on every finding; the shared-group `[REVIEW]` distinction; an interactive Cytoscape graph with "start from this account" highlighting; nmap/CVE correlation onto AD computer objects; concurrent execution where the nmap→CVE chain runs in parallel with the AD analysis (`asyncio`) and the web UI streams each result in over Server-Sent Events as it finishes; a 51-test suite (including a deterministic test that proves the two branches really overlap).

**Not done yet, on purpose:** full ADCS (certificate-template) abuse and the newer dMSA technique are scoped out. The inline graph falls back to a text list on very large domains (I've tested medium-sized ones), and ZIP-path identity matching uses display names, not SIDs.

## What I took away

Integrating the scanner, CVE lookup, and attack-path pieces into one coherent tool was harder than writing any one of them. A finding is only useful with context — "this account can reach Domain Admin, here's the membership that allows it, here's what to remove." And the failed approaches (the bidirectional graph, the plain LDAP bind) taught me more than the parts that worked first try.
