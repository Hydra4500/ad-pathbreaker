# Evidence-backed attack paths: before and after

Input: `samples/sharphound-sample.zip`, a fictional SharpHound-style export for the
`EXAMPLE.LOCAL` domain. Rebuild it with `python samples/make_sample_zip.py`.

| Situation in the sample | What the data shows | Correct output |
|---|---|---|
| ALICE → HELPDESK → DOMAIN ADMINS | ALICE is in HELPDESK, and HELPDESK is nested in DOMAIN ADMINS | Confirmed path, citing both membership records |
| SVC_SQL → DOMAIN ADMINS | SVC_SQL has `WriteDacl` over the group | Confirmed path, citing the ACL record |
| CAROL and BOB share BACKUP STAFF | Sharing a group grants neither account the other's rights | **No path.** A `[REVIEW]` line says what evidence would be needed |

## Before (original `attack.py`)

The search followed group edges in both directions, so it reported six `[PATH]` lines.
Two of them are false (✗): a group that merely shares a member with BOB was treated as
a route to Domain Admins.

```
[PATH] ALICE@EXAMPLE.LOCAL → HELPDESK@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] BACKUP STAFF@EXAMPLE.LOCAL → BOB@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL                ✗
[PATH] BOB@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] CAROL@EXAMPLE.LOCAL → BACKUP STAFF@EXAMPLE.LOCAL → BOB@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL  ✗
[PATH] HELPDESK@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] SVC_SQL@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL
count [PATH] = 6
```

## After (evidence-backed `attack.py`)

Four `[PATH]` lines, all confirmed, each with its source records and the step that breaks
it. One `[REVIEW]` line replaces the false CAROL path.

```
[PATH] ALICE@EXAMPLE.LOCAL → HELPDESK@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed) | evidence: 20261201_groups.json: ALICE@EXAMPLE.LOCAL is a member of HELPDESK@EXAMPLE.LOCAL; 20261201_groups.json: HELPDESK@EXAMPLE.LOCAL is a member of DOMAIN ADMINS@EXAMPLE.LOCAL | fix (breaking any one step is enough): remove ALICE@EXAMPLE.LOCAL from HELPDESK@EXAMPLE.LOCAL OR remove HELPDESK@EXAMPLE.LOCAL from DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] BOB@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed) | evidence: 20261201_groups.json: BOB@EXAMPLE.LOCAL is a member of DOMAIN ADMINS@EXAMPLE.LOCAL | fix (breaking any one step is enough): remove BOB@EXAMPLE.LOCAL from DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] HELPDESK@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed) | evidence: 20261201_groups.json: HELPDESK@EXAMPLE.LOCAL is a member of DOMAIN ADMINS@EXAMPLE.LOCAL | fix (breaking any one step is enough): remove HELPDESK@EXAMPLE.LOCAL from DOMAIN ADMINS@EXAMPLE.LOCAL
[PATH] SVC_SQL@EXAMPLE.LOCAL → DOMAIN ADMINS@EXAMPLE.LOCAL (confirmed) | evidence: 20261201_acls.json: SVC_SQL@EXAMPLE.LOCAL has WriteDacl over DOMAIN ADMINS@EXAMPLE.LOCAL | fix (breaking any one step is enough): remove the WriteDacl right of SVC_SQL@EXAMPLE.LOCAL over DOMAIN ADMINS@EXAMPLE.LOCAL
[REVIEW] CAROL@EXAMPLE.LOCAL and BOB@EXAMPLE.LOCAL share 'BACKUP STAFF@EXAMPLE.LOCAL', which grants no rights. No path from CAROL@EXAMPLE.LOCAL to 'DOMAIN ADMINS@EXAMPLE.LOCAL' is claimed. To claim one, show a membership or dangerous ACL from CAROL@EXAMPLE.LOCAL to BOB@EXAMPLE.LOCAL, BACKUP STAFF@EXAMPLE.LOCAL or DOMAIN ADMINS@EXAMPLE.LOCAL.
count [PATH] = 4 | count [REVIEW] = 1
count [CRITICAL]/[HIGH]/[MEDIUM] rule lines = 9 (unchanged)
```

## What changed in the code

* `extract_relations` and `ldap_enum` record `evidence` on every relation (the JSON file
  name, or `ldap:<attribute>`).
* `find_paths_to_da` and `bfs_path` are replaced by a forward-only search over membership and
  dangerous-ACL edges (`find_confirmed_paths`).
* `format_confirmed_path` writes the chain, the evidence per step and the fix.
* `find_unconfirmed_shared_membership` writes `[REVIEW]` lines where two principals
  share a group but no confirmed path exists.
* `main_full.py` prints `[REVIEW]` lines in its severity listing.

Unchanged: the rule-based findings, `graph_to_json` (group nodes, edge severity, dedup),
the Flask UI, the LDAP and ZIP entry points.

## Limits

* Only ZIP-based analysis is exercised here. The LDAP path uses the same relation builder,
  but no live domain controller was available, so it is untested.
* A path is only as good as the export. A missing ACL edge means a missing finding,
  and nothing here says how complete the export is.
* Relations match on display names (`NAME@DOMAIN`), not SIDs, so the same name in two domains
  would merge.
* Not fixed here: `cve_lookup.py` caches a non-200 NVD response as an empty result for 7 days,
  so a failed lookup looks like "no CVEs". Reproduced with a fake HTTP 500: the second call
  never reached the network.

## Run it

```
python samples/make_sample_zip.py
python -m pytest -v test_capstone.py test_attack_paths.py
python app.py        # open http://localhost:5000 and upload samples/sharphound-sample.zip
```
