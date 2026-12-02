"""The fictional demo: Woodgrove Financial Services, an asset manager with offices in Madrid and Lisbon, reviewing its
Entra ID privileged roles on Wednesday 2 December 2026 with the last 90 days: every eligible and active assignment of the
privileged roles, the PIM activations of the period, the PIM settings of each role and the accounts behind them. Every
company, name and figure is made up; the problems are placed on purpose. The output is deterministic: the same files every
run."""
from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

REVIEW = datetime(2026, 12, 2, 9, 0)
DAYS = 90
START = REVIEW - timedelta(days=DAYS)
DOM = "woodgrove.example"

SETTINGS = {
    "organisation": "Woodgrove Financial Services",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "days": DAYS,
    "critical_roles": ["Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator", "Security Administrator",
                       "Conditional Access Administrator", "Exchange Administrator"],
    "break_glass": [f"bg-admin-01@{DOM}", f"bg-admin-02@{DOM}"],
    "break_glass_tests": ["2026-09-03", "2026-06-10"],
    "test_days": 90,
    "max_global_admins": 4,
    "max_hours": 8,
    "min_justification": 15,
    "frequent": 30,
    "stale_days": 90,
    "score_amber": 90,
    "score_red": 75,
    "previous_score": 58.3,
    "owners": {"identity": "Elena Prieto (Identity team)", "security": "Marcos Ibáñez (Security)", "managers": "Role owners (IT managers)"},
}

FIRST = ["ana", "luis", "marta", "pablo", "elena", "jorge", "lucia", "raul", "clara", "ivan", "nuria", "sergio", "paula", "diego", "irene", "hugo",
         "carmen", "alvaro", "rosa", "tomas", "beatriz", "miguel", "ines", "ruben", "sara", "javier", "alba", "oscar", "noelia", "adrian", "teresa", "victor"]
LAST = ["garcia", "lopez", "martin", "sanchez", "romero", "navarro", "torres", "dominguez", "vazquez", "ramos", "gil", "serrano", "molina", "blanco",
        "suarez", "castro", "ortiz", "rubio", "marin", "sanz", "iglesias", "medina", "garrido", "cortes", "lozano", "cano", "prieto", "mendez", "vega", "rios"]
GOOD = ["{t} reset MFA for a new starter", "{t} mailbox permissions for the finance team", "{t} Intune policy change approved in CAB",
        "{t} unlock and reset password for a trader", "{t} add licences for the Lisbon office", "{t} Teams room account setup",
        "{t} update Conditional Access exclusion for the audit", "{t} investigate a Defender alert on a laptop", "{t} SharePoint site for the new fund",
        "{t} transport rule change for the compliance team", "{t} quarterly access review follow-up", "{t} app registration secret rotation"]
WEAKS = [".", "admin", "work", "x", "BAU", "support", "fix", "tasks"]

# role, [(person, kind)] where kind is E (eligible), P (active, permanent) or A (active with an end date)
PLAN = {
    "Global Administrator": [("carlos.navarro", "P"), ("mario.rios", "P"), ("adm-legacy", "P"), ("javier.ortega", "E"), ("laura.vega", "E"), ("pedro.santos", "E"),
                             ("rosa.castillo", "E")],
    "Privileged Role Administrator": [("javier.ortega", "E"), ("elena.prieto", "E")],
    "Security Administrator": [("marcos.ibanez", "E"), ("sara.lozano", "E"), ("diego.cano", "E"), ("ivan.medina", "E"), ("alba.gil", "E")],
    "Exchange Administrator": [("ana.ruiz", "E"), ("luis.marin", "E"), ("noelia.sanz", "E"), ("tomas.vega", "E"), ("ruben.rubio", "E"), ("irene.cortes", "E"),
                               ("oscar.blanco", "P"), ("paula.romero", "P")],
    "SharePoint Administrator": [("beatriz.molina", "E"), ("hugo.iglesias", "E"), ("victor.garrido", "E")],
    "Intune Administrator": [("adrian.serrano", "E"), ("clara.ortiz", "E"), ("miguel.castro", "E"), ("ines.suarez", "E"), ("jorge.ramos", "E"),
                             ("teresa.mendez", "E"), ("nuria.prieto", "E"), ("raul.dominguez", "E"), ("sergio.lopez", "P"), ("lucia.martin", "P"), ("pablo.garcia", "P")],
    "User Administrator": [("ana.ruiz", "E"), ("marta.sanchez", "E"), ("elena.torres", "E"), ("carmen.vazquez", "E"), ("alvaro.navarro", "E"), ("rosa.lopez", "E")],
    "Helpdesk Administrator": [("ana.ruiz", "E"), ("marta.sanchez", "E"), ("elena.torres", "E"), ("carmen.vazquez", "E"), ("alvaro.navarro", "E"),
                               ("rosa.lopez", "E"), ("victor.ramos", "E"), ("ines.gil", "E"), ("david.leiva", "E"), ("sonia.moreno", "E"),
                               ("ines.blanco", "P"), ("pablo.mendez", "P"), ("sara.vega", "P"), ("hugo.rubio", "P")],
    "Conditional Access Administrator": [("marcos.ibanez", "E"), ("elena.prieto", "E")],
    "Teams Administrator": [("victor.garrido", "E"), ("noelia.sanz", "E"), ("adrian.serrano", "E"), ("tomas.vega", "E")],
    "Application Administrator": [("elena.prieto", "E"), ("diego.cano", "E"), ("j.whitfield_northbridge-consulting.example#EXT#", "E")],
    "Authentication Administrator": [("ana.ruiz", "E"), ("marta.sanchez", "E"), ("victor.ramos", "E"), ("ines.gil", "E")],
    "Billing Administrator": [("carlos.navarro", "E"), ("laura.gomez", "E")],
    "Global Reader": [("auditor.ext", "E"), ("risk.team", "E"), ("carlos.navarro", "E"), ("marcos.ibanez", "E"), ("sara.lozano", "E")],
}
# how often each eligible person activates each role in 90 days (0 = never); the rest default to a few times
RATE = {("ana.ruiz", "Exchange Administrator"): 58, ("marcos.ibanez", "Security Administrator"): 22, ("javier.ortega", "Global Administrator"): 9,
        ("laura.vega", "Global Administrator"): 6, ("pedro.santos", "Global Administrator"): 3, ("rosa.castillo", "Global Administrator"): 0,
        ("elena.prieto", "Privileged Role Administrator"): 4, ("javier.ortega", "Privileged Role Administrator"): 0, ("victor.garrido", "SharePoint Administrator"): 0,
        ("tomas.vega", "Exchange Administrator"): 0, ("irene.cortes", "Exchange Administrator"): 0, ("raul.dominguez", "Intune Administrator"): 0,
        ("nuria.prieto", "Intune Administrator"): 0, ("rosa.lopez", "User Administrator"): 0, ("alvaro.navarro", "Helpdesk Administrator"): 0,
        ("laura.gomez", "Billing Administrator"): 0, ("tomas.vega", "Teams Administrator"): 0, ("diego.cano", "Application Administrator"): 0,
        ("j.whitfield_northbridge-consulting.example#EXT#", "Application Administrator"): 5, ("victor.ramos", "Authentication Administrator"): 0,
        ("david.leiva", "Helpdesk Administrator"): 0, ("sonia.moreno", "Helpdesk Administrator"): 0}
WEAK_PEOPLE = {"luis.marin": 0.7, "adrian.serrano": 0.6, "victor.ramos": 0.8, "ines.gil": 0.5}
LONG = {("marcos.ibanez", "Security Administrator"): 24}
DISABLED = {"david.leiva", "sonia.moreno"}                       # left the company in October
STALE = {"rosa.castillo": datetime(2026, 7, 21, 9, 12), "adm-legacy": datetime(2026, 3, 2, 18, 40)}
POLICIES = {"Global Administrator": (8, True, True, False, False), "Privileged Role Administrator": (4, True, True, False, True),
            "Security Administrator": (24, True, True, False, False), "Exchange Administrator": (8, False, True, False, False),
            "Conditional Access Administrator": (4, True, True, False, True)}


def upn(p: str) -> str:
    return p if "#EXT#" in p else f"{p}@{DOM}"


def _csv(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def _t(x: datetime) -> str:
    return x.strftime("%Y-%m-%d %H:%M:%S")


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(69)
    assigns, acts, people = [], [], {}
    for bgp in ("bg-admin-01", "bg-admin-02"):
        assigns.append([upn(bgp), "User", "Global Administrator", "Active", "2024-02-12 10:00:00", "", "/"])
    for role, xs in PLAN.items():
        for p, k in xs:
            start = REVIEW - timedelta(days=rnd.randint(120, 700))
            end = "" if k in ("P",) else _t(REVIEW + timedelta(days=rnd.randint(60, 365))) if k == "E" else _t(REVIEW + timedelta(days=30))
            assigns.append([upn(p), "User", role, "Eligible" if k == "E" else "Active", _t(start), end, "/"])
            people[p] = people.get(p) or start
            if k != "E":
                continue
            n = RATE.get((p, role), rnd.randint(2, 9))
            for _ in range(n):
                when = START + timedelta(days=rnd.uniform(0.5, DAYS - 0.5))
                when = when.replace(hour=rnd.randint(7, 19), minute=rnd.randint(0, 59), second=0)
                h = LONG[(p, role)] if (p, role) in LONG and rnd.random() < 0.5 else rnd.choice([1, 2, 2, 4, 4, 8])
                weak = rnd.random() < WEAK_PEOPLE.get(p, 0.04)
                t = f"INC-{rnd.randint(41000, 49999)}"
                acts.append([_t(when), upn(p), role, h, rnd.choice(WEAKS) if weak else rnd.choice(GOOD).format(t=t), "" if weak else t])
    assigns.append(["svc-backup-connector", "ServicePrincipal", "Global Administrator", "Active", "2023-11-06 12:00:00", "", "/"])
    assigns.append(["svc-hr-sync", "ServicePrincipal", "User Administrator", "Active", "2024-05-20 12:00:00", "", "/"])
    accounts = [[upn("bg-admin-01"), "true", "Member", "2026-11-27 14:12:00", "2024-02-12 10:00:00"],
                [upn("bg-admin-02"), "true", "Member", "2026-06-10 11:03:00", "2024-02-12 10:00:00"]]
    for p, created in sorted(people.items()):
        guest = "#EXT#" in p
        last = STALE.get(p) or REVIEW - timedelta(days=rnd.randint(0, 6), hours=rnd.randint(0, 20))
        accounts.append([upn(p), "false" if p in DISABLED else "true", "Guest" if guest else "Member", _t(last), _t(created - timedelta(days=rnd.randint(0, 400)))])
    roles = sorted(PLAN) + ["Privileged Authentication Administrator"]
    pol = []
    for r in roles:
        mx, mfa, just, ticket, appr = POLICIES.get(r, (8, True, True, False, False))
        pol.append([r, f"PT{mx}H", *("true" if x else "false" for x in (mfa, just, ticket, appr))])
    _csv(folder / "assignments.csv", ["Principal", "PrincipalType", "Role", "Assignment", "Start", "End", "Scope"], assigns)
    _csv(folder / "activations.csv", ["Time", "Principal", "Role", "Hours", "Justification", "Ticket"], sorted(acts))
    _csv(folder / "policies.csv", ["Role", "MaxHours", "RequireMFA", "RequireJustification", "RequireTicket", "RequireApproval"], pol)
    _csv(folder / "accounts.csv", ["Principal", "Enabled", "UserType", "LastSignIn", "Created"], accounts)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
