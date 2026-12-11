# Integrating hlaudit with Capstone: options and decision

## What the hlaudit output looks like

`findings.jsonl` holds one JSON object per line, with `record_type` set to `run`, `check` or
`finding`. Every record carries `run_label` (`fixture` or the label you set), and checks carry
`status` and `finding_count` (`null` when the check did not run). A finding has `asset`,
`kind`, `package`, `installed_version`, `advisory_id`, `aliases`, `evidence[]` (one entry per
tool), `file_path` and `severity`. Secret findings have no value field, and a scan of the fixture
output finds no token.

Assets in the fixture output: `shop` (a repo name), `shop-app` (a repo name), `shop-image` (an
image tarball name) and `kali-fixture` (a host name).

## What Capstone's graph uses as identity

* AD analysis: principals as `NAME@DOMAIN` strings and groups as `NAME@DOMAIN`. No SIDs.
* Network scan: `host` as an IP address, plus port, product and CPE.

No hlaudit asset name matches either key. A name match such as `shop` against a hostname would be a guess.

## The three options

| Option | Benefit shown | Cost | Decision |
|---|---|---|---|
| **A. Keep independent** | Nothing is lost. Each tool keeps its own evidence and coverage rules. | Correlation is manual. | **Recommended now.** |
| **B. Read-only importer** | Could add homelab findings beside a matching host. | Needs an explicit asset inventory (asset ↔ IP ↔ AD account). Without it every finding is unmapped. | Revisit when Capstone has an inventory. Not built. |
| **C. Share code** | Avoids duplicating a parser. | Couples the two projects. The JSONL schema is already the contract, so the shared part is small. | Not recommended. |

## Why not B now

An importer would add facts (`example/fixture-http 1.0.0 in shop has CVE-0000-0001`), but no
relationship. The attack-path logic only creates edges from AD membership and ACLs, so new facts
would not change any path. Its value depends on an inventory the project does not have yet.

## What a future importer must do

1. Read only `findings.jsonl`. Never run hlaudit or scan from Capstone.
2. Skip `run_label = fixture` unless asked to include it.
3. Keep `status` on every check. A `partial`, `unavailable` or `failed` check is shown as
   incomplete coverage, never as zero findings.
4. Map `asset` through an explicit file you maintain. Anything unmatched, or matched by name
   only, goes to a REVIEW list.
5. Keep `evidence[]`, `check_ids` and `finding_key` in the output.

No importer code has been written or tested.
