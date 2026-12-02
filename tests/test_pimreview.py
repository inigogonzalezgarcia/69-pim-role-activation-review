import csv
import hashlib
import json
from pathlib import Path

import pytest

from pimreview import simulate
from pimreview.checks import review, summary
from pimreview.cli import OUTPUTS, run
from pimreview.model import hours, kind, load, parse_dt, principal_type

REVIEW = "2026-12-02 09:00:00"
AH = ["Principal", "PrincipalType", "Role", "Assignment", "Start", "End", "Scope"]
XH = ["Time", "Principal", "Role", "Hours", "Justification", "Ticket"]
PH = ["Role", "MaxHours", "RequireMFA", "RequireJustification", "RequireTicket", "RequireApproval"]
CH = ["Principal", "Enabled", "UserType", "LastSignIn", "Created"]
BG = ["bg1@t.example", "bg2@t.example"]
GOOD = "INC-1234 reset MFA for a new starter"


def u(name):
    return f"{name}@t.example"


def write(folder: Path, assigns, acts=None, policies=None, accounts=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, header, rows in (("assignments.csv", AH, assigns), ("activations.csv", XH, acts), ("policies.csv", PH, policies), ("accounts.csv", CH, accounts)):
        if rows is None:
            continue
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    base = {"organisation": "Test", "review": REVIEW, "break_glass": BG, "break_glass_tests": ["2026-11-20"]}
    (folder / "settings.json").write_text(json.dumps({**base, **(settings or {})}), encoding="utf-8")
    return folder


def healthy():
    """Two tested emergency accounts, four people eligible for small roles who activate them with real reasons, strict
    settings on the critical roles."""
    assigns = [[b, "User", "Global Administrator", "Active", "2024-01-01", "", "/"] for b in BG]
    acts, accounts = [], [[b, "true", "Member", "2026-11-20 10:00:00", "2024-01-01"] for b in BG]
    for i, role in enumerate(["Helpdesk Administrator", "Intune Administrator", "User Administrator", "Global Administrator"]):
        assigns.append([u(f"p{i}"), "User", role, "Eligible", "2026-01-01", "2027-06-01", "/"])
        acts += [[f"2026-11-{10 + n:02d} 10:00:00", u(f"p{i}"), role, 2, GOOD, "INC-1234"] for n in range(3)]
        accounts.append([u(f"p{i}"), "true", "Member", "2026-12-01 08:00:00", "2025-01-01"])
    policies = [[r, "PT8H", "true", "true", "false", "true"] for r in ("Global Administrator", "Privileged Role Administrator", "Security Administrator", "Exchange Administrator")]
    return assigns, acts, policies, accounts


def codes(rv):
    return [f.code for f in rv.findings]


def test_model_helpers():
    assert hours("PT8H") == 8 and hours("P1D") == 24 and hours("PT30M") == 0.5 and hours("4,5") == 4.5 and hours("") == 0
    assert kind("eligible") == "Eligible" and kind("Assigned") == "Active" and kind("Activated") == "Activated"
    assert principal_type("#microsoft.graph.servicePrincipal") == "ServicePrincipal" and principal_type("Group") == "Group" and principal_type("") == "User"
    assert parse_dt("2026-11-27T14:12:00.1234567Z").hour == 14 and parse_dt("27/11/2026 14:12").day == 27 and parse_dt("soon") is None


def test_healthy_tenant_has_no_findings(tmp_path):
    d = load(write(tmp_path, *healthy()))
    rv = review(d)
    assert rv.findings == []
    assert rv.status == "GREEN" and rv.score == 100.0 and rv.decisions == []


def test_standing_access(tmp_path):
    a, x, p, c = healthy()
    a += [[u("perm"), "User", "Global Administrator", "Active", "2025-01-01", "", "/"], [u("hd"), "User", "Helpdesk Administrator", "Active", "2025-01-01", "", "/"],
          ["svc-app", "ServicePrincipal", "Exchange Administrator", "Active", "2025-01-01", "", "/"],
          ["j.doe_partner.example#EXT#", "User", "Application Administrator", "Eligible", "2026-11-01", "2027-01-01", "/"]]
    c += [[u("perm"), "true", "Member", "2026-12-01", ""], [u("hd"), "true", "Member", "2026-12-01", ""]]
    rv = review(load(write(tmp_path, a, x, p, c)))
    sev = {(f.code, f.subject): f.severity for f in rv.findings}
    assert sev[("PERMANENT-ACTIVE", "Global Administrator")] == "RED"
    assert sev[("PERMANENT-ACTIVE", "Helpdesk Administrator")] == "AMBER"
    assert sev[("SERVICE-PRINCIPAL", "svc-app")] == "RED"
    assert sev[("GUEST-PRIVILEGED", "j.doe_partner.example")] == "RED"
    assert "GLOBAL-ADMINS" not in codes(rv)


def test_global_admins_over_the_limit_leave_out_the_emergency_accounts(tmp_path):
    a, x, p, c = healthy()
    a += [[u(f"ga{i}"), "User", "Global Administrator", "Eligible", "2026-11-01", "2027-06-01", "/"] for i in range(3)]
    rv = review(load(write(tmp_path, a, x, p, c, {"max_global_admins": 3})))
    f = next(f for f in rv.findings if f.code == "GLOBAL-ADMINS")
    assert f.text.startswith("4 accounts") and "bg1" not in f.text


def test_inactive_accounts(tmp_path):
    a, x, p, c = healthy()
    a += [[u("gone"), "User", "Helpdesk Administrator", "Eligible", "2026-11-01", "2027-01-01", "/"],
          [u("old"), "User", "Helpdesk Administrator", "Eligible", "2026-11-01", "2027-01-01", "/"]]
    c += [[u("gone"), "false", "Member", "2026-11-30", ""], [u("old"), "true", "Member", "2026-05-01", ""]]
    rv = review(load(write(tmp_path, a, x, p, c)))
    f = next(f for f in rv.findings if f.code == "INACTIVE-ACCOUNT")
    assert "gone (disabled)" in f.text and "old (no sign-in since 01 May 2026)" in f.text


def test_activations(tmp_path):
    a, x, p, c = healthy()
    a += [[u("sec"), "User", "Security Administrator", "Eligible", "2026-01-01", "2027-06-01", "/"],
          [u("daily"), "User", "Exchange Administrator", "Eligible", "2026-01-01", "2027-06-01", "/"]]
    c += [[u("sec"), "true", "Member", "2026-12-01", ""], [u("daily"), "true", "Member", "2026-12-01", ""]]
    x += [["2026-11-03 09:00:00", u("sec"), "Security Administrator", 24, "admin", ""], ["2026-11-04 09:00:00", u("sec"), "Security Administrator", "PT2H", ".", ""],
          ["2026-11-05 09:00:00", u("sec"), "Security Administrator", 2, "fix", ""]]
    x += [[f"2026-{10 + n // 28}-{1 + n % 28:02d} 08:00:00", u("daily"), "Exchange Administrator", 4, GOOD, "INC-1"] for n in range(35)]
    x += [["2026-06-01 09:00:00", u("sec"), "Security Administrator", 24, "admin", ""]]           # before the period
    rv = review(load(write(tmp_path, a, x, p, c)))
    weak = next(f for f in rv.findings if f.code == "WEAK-JUSTIFICATION")
    assert weak.text.startswith("3 activations of") and "sec (3)" in weak.text
    long_ = next(f for f in rv.findings if f.code == "LONG-ACTIVATION")
    assert long_.text.startswith("1 activation of critical roles for more than 8 hours")
    freq = next(f for f in rv.findings if f.code == "FREQUENT-ACTIVATION")
    assert freq.subject == "daily" and "35 times" in freq.text
    sec = next(r for r in rv.principals if r["principal"] == u("sec"))
    assert "WEAK-JUSTIFICATION" in sec["findings"] and "LONG-ACTIVATION" in sec["findings"]


def test_unused_eligible_roles(tmp_path):
    a, x, p, c = healthy()
    a += [[u("idle"), "User", "SharePoint Administrator", "Eligible", "2026-01-01", "2027-06-01", "/"],
          [u("new"), "User", "SharePoint Administrator", "Eligible", "2026-11-20", "2027-06-01", "/"]]       # too recent to count
    c += [[u("idle"), "true", "Member", "2026-12-01", ""], [u("new"), "true", "Member", "2026-12-01", ""]]
    rv = review(load(write(tmp_path, a, x, p, c)))
    f = next(f for f in rv.findings if f.code == "UNUSED-ELIGIBLE")
    assert f.text.startswith("1 eligible assignment") and "idle (SharePoint Administrator)" in f.text


def test_role_settings(tmp_path):
    a, x, p, c = healthy()
    p = [["Global Administrator", "PT8H", "true", "true", "false", "false"], ["Exchange Administrator", "PT8H", "false", "true", "false", "false"],
         ["Security Administrator", "24", "true", "false", "false", "false"]]
    a += [[u("sec"), "User", "Security Administrator", "Eligible", "2026-11-01", "2027-06-01", "/"],
          [u("exo"), "User", "Exchange Administrator", "Eligible", "2026-11-01", "2027-06-01", "/"]]
    rv = review(load(write(tmp_path, a, x, p, c)))
    by = {(f.code, f.subject): f for f in rv.findings}
    assert by[("SETTING-NO-MFA", "Exchange Administrator")].severity == "RED"
    assert "no approval" in by[("SETTING-WEAK", "Global Administrator")].text
    assert "no justification and windows of up to 24 hours" in by[("SETTING-WEAK", "Security Administrator")].text.replace(", ", " and ")
    ga = next(r for r in rv.roles if r["role"] == "Global Administrator")
    assert ga["critical"] == "yes" and ga["approval"] == "no" and ga["max_hours"] == "8"


def test_emergency_accounts(tmp_path):
    a, x, p, c = healthy()
    a = [r for r in a if r[0] != BG[1]]
    c = [[BG[0], "true", "Member", "2026-11-28 22:10:00", ""], [BG[1], "true", "Member", "2026-05-01", ""]] + c[2:]
    rv = review(load(write(tmp_path, a, x, p, c)))
    by = {f.code: f for f in rv.findings}
    assert by["BREAK-GLASS-COUNT"].severity == "RED"
    assert by["BREAK-GLASS-USED"].subject == "bg1" and by["BREAK-GLASS-UNTESTED"].subject == "bg2"
    assert by["BREAK-GLASS-COUNT"].due.date().isoformat() == "2026-12-03"
    rv2 = review(load(write(tmp_path / "t", a, x, p, c, {"break_glass_tests": ["2026-11-28"]})))
    assert "BREAK-GLASS-USED" not in codes(rv2)


def test_score_status_and_decisions(tmp_path):
    a, x, p, c = healthy()
    a += [[u("hd"), "User", "Helpdesk Administrator", "Active", "2025-01-01", "", "/"]]
    c += [[u("hd"), "true", "Member", "2026-12-01", ""]]
    d = load(write(tmp_path, a, x, p, c, {"previous_score": 70}))
    rv = review(d)
    assert rv.score == 80.0 and rv.status == "AMBER"                   # one amber finding, score between 75 and 90
    assert rv.decisions[0]["decision"] == "Remove the standing access"
    sm = summary(d, rv)
    assert sm["principals"] == 5 and sm["healthy"] == 4 and sm["permanent"] == 1 and sm["amber"] == 1
    a += [[u("ga"), "User", "Global Administrator", "Active", "2025-01-01", "", "/"]]
    assert review(load(write(tmp_path / "r", a, x, p, c))).status == "RED"   # a red finding makes the review red


def test_other_column_names_and_missing_files(tmp_path):
    f = tmp_path / "a"
    f.mkdir()
    (f / "assignments.csv").write_text("UserPrincipalName;Type;RoleName;AssignmentType;StartDateTime;EndDateTime\n"
                                       "x@t.example;#microsoft.graph.user;Helpdesk Administrator;eligible;2026-01-01T10:00:00Z;permanent\n", encoding="utf-8")
    d = load(f)
    assert d.assignments[0].kind == "Eligible" and d.assignments[0].permanent and d.assignments[0].role == "Helpdesk Administrator"
    assert d.sources == {"assignments.csv": 1}
    with pytest.raises(FileNotFoundError):
        load(tmp_path / "nothing")


def test_demo_end_to_end(tmp_path):
    simulate.write(tmp_path / "data")
    sm = run(tmp_path / "data", tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).stat().st_size > 0
    assert sm["status"] == "RED" and sm["principals"] == 52 and sm["healthy"] == 18 and sm["red"] == 5 and sm["decisions"] == 6
    got = set(c for c in (tmp_path / "out" / "findings.csv").read_text(encoding="utf-8").split(",") if c.isupper() and "-" in c)
    assert {"GUEST-PRIVILEGED", "SETTING-NO-MFA", "BREAK-GLASS-USED", "BREAK-GLASS-UNTESTED", "FREQUENT-ACTIVATION", "UNUSED-ELIGIBLE"} <= got
    assert "Decisions" in (tmp_path / "out" / "pim-pack.md").read_text(encoding="utf-8")


def test_demo_is_deterministic(tmp_path):
    def digest(folder):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(simulate.write(folder).iterdir())}
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
