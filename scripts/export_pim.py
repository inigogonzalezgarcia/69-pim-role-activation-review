#!/usr/bin/env python3
"""Read-only export from Microsoft Graph for pimreview: assignments.csv (every eligible and active Entra ID role
assignment), activations.csv (the PIM activations of the last days, with their reason, ticket and duration),
policies.csv (each role's PIM settings) and accounts.csv (the accounts behind the roles, with their last sign-in).
GET requests only, standard library only.

    export GRAPH_TOKEN=...      # an access token for Microsoft Graph with the permissions below
    python scripts/export_pim.py --out data

Permissions (application or delegated, read only): RoleManagement.Read.Directory, RoleManagementPolicy.Read.Directory,
User.Read.All and AuditLog.Read.All (for the last sign-in). The token is read from the environment and never written
anywhere. Check the output against your own tenant before relying on it."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

GRAPH = "https://graph.microsoft.com/v1.0"


def get(url: str, token: str) -> dict:
    req = urllib.request.Request(url, method="GET", headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def get_all(url: str, token: str) -> list:
    out = []
    while url:
        page = get(url, token)
        out += page.get("value", [])
        url = page.get("@odata.nextLink")
    return out


def q(path: str, **params) -> str:
    return GRAPH + path + ("?" + urllib.parse.urlencode(params, safe="$,'()=/") if params else "")


def write(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)
    print(f"{path}: {len(rows)} rows")


def name(p: dict) -> str:
    return p.get("userPrincipalName") or p.get("displayName") or p.get("id", "")


def ptype(p: dict) -> str:
    return p.get("@odata.type", "#microsoft.graph.user").replace("#microsoft.graph.", "")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=Path("data"))
    p.add_argument("--days", type=int, default=90, help="activations of the last N days (default 90)")
    a = p.parse_args()
    token = os.environ.get("GRAPH_TOKEN")
    if not token:
        print("error: set GRAPH_TOKEN to a Microsoft Graph access token", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    roles = {r["id"]: r["displayName"] for r in get_all(q("/roleManagement/directory/roleDefinitions", **{"$select": "id,displayName"}), token)}
    principals: dict[str, dict] = {}

    assigns = []
    for path, kind in (("roleEligibilityScheduleInstances", "Eligible"), ("roleAssignmentScheduleInstances", None)):
        for x in get_all(q(f"/roleManagement/directory/{path}", **{"$expand": "principal"}), token):
            pr = x.get("principal") or {"id": x.get("principalId", "")}
            principals[pr.get("id", "")] = pr
            k = kind or ("Activated" if x.get("assignmentType") == "Activated" else "Active")
            assigns.append([name(pr), ptype(pr), roles.get(x.get("roleDefinitionId"), x.get("roleDefinitionId")), k, (x.get("startDateTime") or "")[:19],
                            (x.get("endDateTime") or "")[:19], x.get("directoryScopeId") or "/"])
    write(a.out / "assignments.csv", ["Principal", "PrincipalType", "Role", "Assignment", "Start", "End", "Scope"], assigns)

    since = (datetime.now(timezone.utc) - timedelta(days=a.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    acts = []
    flt = f"action eq 'selfActivate' and createdDateTime ge {since}"
    try:
        reqs = get_all(q("/roleManagement/directory/roleAssignmentScheduleRequests", **{"$filter": flt, "$expand": "principal"}), token)
    except urllib.error.HTTPError:                       # some tenants do not filter on createdDateTime: filter here instead
        reqs = [x for x in get_all(q("/roleManagement/directory/roleAssignmentScheduleRequests", **{"$filter": "action eq 'selfActivate'", "$expand": "principal"}), token)
                if (x.get("createdDateTime") or "") >= since]
    for x in reqs:
        pr = x.get("principal") or principals.get(x.get("principalId"), {"id": x.get("principalId", "")})
        exp = (x.get("scheduleInfo") or {}).get("expiration") or {}
        acts.append([(x.get("createdDateTime") or "")[:19], name(pr), roles.get(x.get("roleDefinitionId"), x.get("roleDefinitionId")), exp.get("duration") or "",
                     x.get("justification") or "", (x.get("ticketInfo") or {}).get("ticketNumber") or ""])
    write(a.out / "activations.csv", ["Time", "Principal", "Role", "Hours", "Justification", "Ticket"], acts)

    pols = []
    flt = "scopeId eq '/' and scopeType eq 'DirectoryRole'"
    for x in get_all(q("/policies/roleManagementPolicyAssignments", **{"$filter": flt, "$expand": "policy($expand=rules)"}), token):
        rules = {r.get("id"): r for r in (x.get("policy") or {}).get("rules", [])}
        enabled = set((rules.get("Enablement_EndUser_Assignment") or {}).get("enabledRules") or [])
        approval = ((rules.get("Approval_EndUser_Assignment") or {}).get("setting") or {}).get("isApprovalRequired", False)
        auth_ctx = (rules.get("AuthenticationContext_EndUser_Assignment") or {}).get("isEnabled", False)
        pols.append([roles.get(x.get("roleDefinitionId"), x.get("roleDefinitionId")), (rules.get("Expiration_EndUser_Assignment") or {}).get("maximumDuration") or "",
                     str("MultiFactorAuthentication" in enabled or bool(auth_ctx)).lower(), str("Justification" in enabled).lower(),
                     str("Ticketing" in enabled).lower(), str(bool(approval)).lower()])
    write(a.out / "policies.csv", ["Role", "MaxHours", "RequireMFA", "RequireJustification", "RequireTicket", "RequireApproval"], pols)

    accounts = []
    for pid, pr in principals.items():
        if ptype(pr) != "user" or not pid:
            continue
        try:
            u = get(q(f"/users/{pid}", **{"$select": "userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity"}), token)
        except urllib.error.HTTPError:
            continue
        si = u.get("signInActivity") or {}
        last = max(si.get("lastSignInDateTime") or "", si.get("lastNonInteractiveSignInDateTime") or "")
        accounts.append([u.get("userPrincipalName", ""), str(u.get("accountEnabled", True)).lower(), u.get("userType") or "Member", last[:19],
                         (u.get("createdDateTime") or "")[:19]])
    write(a.out / "accounts.csv", ["Principal", "Enabled", "UserType", "LastSignIn", "Created"], accounts)
    print("Add the emergency accounts (break_glass) and the dates they were tested (break_glass_tests) to settings.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
