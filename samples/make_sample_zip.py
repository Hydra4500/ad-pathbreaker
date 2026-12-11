"""
Builds samples/sharphound-sample.zip: a small, fictional SharpHound-style export
(users, groups, ACLs) for trying the analyser. Every name is invented and the
domain is EXAMPLE.LOCAL. Run:  python samples/make_sample_zip.py
"""

import json
import zipfile
from pathlib import Path

DOMAIN = "EXAMPLE.LOCAL"
HERE = Path(__file__).resolve().parent


def user(name, spn=False, admincount=False, enabled=True):
    return {"Properties": {"name": f"{name}@{DOMAIN}", "hasspn": spn,
                           "admincount": admincount, "enabled": enabled}}


def group(name, members):
    return {"Properties": {"name": f"{name}@{DOMAIN}"},
            "Members": [{"Name": m, "ObjectType": t} for m, t in members]}


def build(out_path: Path) -> None:
    users = {"data": [user("BOB"), user("ALICE"), user("CAROL"),
                      user("SVC_SQL", spn=True),
                      user("OLD_ADMIN", admincount=True, enabled=False)]}
    groups = {"data": [
        # HELPDESK is nested in DOMAIN ADMINS: ALICE reaches DA through it (confirmed).
        group("DOMAIN ADMINS", [(f"BOB@{DOMAIN}", "User"), (f"HELPDESK@{DOMAIN}", "Group")]),
        group("HELPDESK", [(f"ALICE@{DOMAIN}", "User"), (f"BOB@{DOMAIN}", "User")]),
        # CAROL shares BACKUP STAFF with BOB, but nothing grants her BOB's rights.
        group("BACKUP STAFF", [(f"CAROL@{DOMAIN}", "User"), (f"BOB@{DOMAIN}", "User")]),
    ]}
    acls = {"data": [{"PrincipalName": f"SVC_SQL@{DOMAIN}",
                      "ObjectName": f"DOMAIN ADMINS@{DOMAIN}", "RightName": "WriteDacl"}]}
    computers = {"data": [{"Properties": {
        "name": f"DC01.{DOMAIN}", "dnshostname": f"dc01.{DOMAIN.lower()}",
        "samaccountname": "DC01$"}}]}
    with zipfile.ZipFile(out_path, "w") as zf:
        zf.writestr("20261201_users.json", json.dumps(users, indent=2))
        zf.writestr("20261201_groups.json", json.dumps(groups, indent=2))
        zf.writestr("20261201_acls.json", json.dumps(acls, indent=2))
        zf.writestr("20261201_computers.json", json.dumps(computers, indent=2))


if __name__ == "__main__":
    target = HERE / "sharphound-sample.zip"
    build(target)
    print(f"wrote {target}")
