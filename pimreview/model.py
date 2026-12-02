"""Loading: the Entra ID role assignments, eligible and active (assignments.csv), the PIM activations of the period with
their justification, ticket and duration (activations.csv), each role's PIM settings (policies.csv), the accounts behind
them with their state and last sign-in (accounts.csv) and the review settings (settings.json). Forgiving column names, into
plain dataclasses. assignments.csv is required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ASSIGN_ALIASES = {
    "principal": ["Principal", "UserPrincipalName", "PrincipalName"],
    "type": ["PrincipalType", "Type"],
    "role": ["Role", "RoleName", "RoleDefinition"],
    "kind": ["Assignment", "AssignmentType", "Kind"],
    "start": ["Start", "StartDateTime"],
    "end": ["End", "EndDateTime"],
    "scope": ["Scope", "DirectoryScope"],
}
ACTIVATION_ALIASES = {
    "time": ["Time", "CreatedDateTime", "Activated"],
    "principal": ["Principal", "UserPrincipalName"],
    "role": ["Role", "RoleName"],
    "hours": ["Hours", "Duration", "DurationHours"],
    "justification": ["Justification", "Reason"],
    "ticket": ["Ticket", "TicketNumber"],
}
POLICY_ALIASES = {
    "role": ["Role", "RoleName"],
    "max_hours": ["MaxHours", "MaxActivationHours", "MaximumDuration"],
    "mfa": ["RequireMFA", "MFA"],
    "justification": ["RequireJustification", "Justification"],
    "ticket": ["RequireTicket", "Ticket"],
    "approval": ["RequireApproval", "Approval"],
}
ACCOUNT_ALIASES = {
    "principal": ["Principal", "UserPrincipalName"],
    "enabled": ["Enabled", "AccountEnabled"],
    "user_type": ["UserType", "Kind"],
    "last_signin": ["LastSignIn", "LastSignInDateTime"],
    "created": ["Created", "CreatedDateTime"],
}
FILES = {"assignments.csv": "Role assignments", "activations.csv": "Activations", "policies.csv": "Role settings", "accounts.csv": "Accounts"}


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "required", "on"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and "T" in s:
        s = s.split(".")[0]
    s = re.sub(r"[+-]\d\d:\d\d$", "", s) if "T" in s else s
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def hours(v) -> float:
    """'8', '8.5', 'PT8H', 'PT30M', 'P1D' -> hours."""
    s = str(v or "").strip().upper()
    if not s:
        return 0.0
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", s)
    if m and s != "P":
        d, h, mi = (int(x or 0) for x in m.groups())
        return d * 24 + h + mi / 60
    try:
        return float(s.replace(",", "."))
    except ValueError:
        return 0.0


def principal_type(v) -> str:
    t = _norm(v).replace("#microsoft.graph.", "")
    if "service" in t or "app" in t:
        return "ServicePrincipal"
    if "group" in t:
        return "Group"
    return "User"


def kind(v) -> str:
    """'Eligible', 'Active', 'Assigned', 'Activated' -> Eligible, Active or Activated (an active window from an eligible one)."""
    t = _norm(v)
    if t.startswith("elig"):
        return "Eligible"
    if t.startswith("activated"):
        return "Activated"
    return "Active"


@dataclass
class Assignment:
    principal: str
    role: str
    kind: str = "Active"                 # Eligible, Active (assigned) or Activated
    type: str = "User"
    start: datetime | None = None
    end: datetime | None = None          # None: permanent
    scope: str = "/"

    @property
    def permanent(self) -> bool:
        return self.end is None


@dataclass
class Activation:
    time: datetime
    principal: str
    role: str
    hours: float = 0.0
    justification: str = ""
    ticket: str = ""


@dataclass
class Policy:
    role: str
    max_hours: float = 8.0
    mfa: bool = True
    justification: bool = True
    ticket: bool = False
    approval: bool = False


@dataclass
class Account:
    principal: str
    enabled: bool = True
    user_type: str = "Member"
    last_signin: datetime | None = None
    created: datetime | None = None

    @property
    def guest(self) -> bool:
        return _norm(self.user_type) == "guest" or "#ext#" in self.principal.lower()


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    days: int = 90                       # activations looked at
    privileged_roles: list = field(default_factory=list)   # empty: every role but the readers
    critical_roles: list = field(default_factory=lambda: ["Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
                                                          "Security Administrator", "Conditional Access Administrator", "Exchange Administrator"])
    break_glass: list = field(default_factory=list)        # the emergency accounts' UPNs
    break_glass_tests: list = field(default_factory=list)  # dates the emergency accounts were signed in to on purpose (tests)
    test_days: int = 90                  # an emergency account not signed in to for longer than this is untested
    max_global_admins: int = 4           # Global Administrators besides the emergency accounts
    max_hours: float = 8.0               # longest activation window for a critical role
    min_justification: int = 15          # characters
    frequent: int = 30                   # activations of one role by one person in the period
    stale_days: int = 90                 # no sign-in for longer than this
    score_amber: float = 90.0
    score_red: float = 75.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"identity": "Identity team", "security": "Security", "managers": "Role owners"})


@dataclass
class Data:
    assignments: list[Assignment]
    activations: list[Activation] = field(default_factory=list)
    policies: dict = field(default_factory=dict)       # role -> Policy
    accounts: dict = field(default_factory=dict)       # principal (lower) -> Account
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    head = text.splitlines()[0] if text else ""
    delim = "," if head.count(",") >= head.count(";") else ";"
    return list(csv.DictReader(text.splitlines(), delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def load(folder: Path) -> Data:
    folder = Path(folder)
    if not (folder / "assignments.csv").exists():
        raise FileNotFoundError(f"{folder / 'assignments.csv'} not found: see docs/data-format.md (export_pim.py writes it)")
    d = Data(assignments=[], settings=_settings(folder / "settings.json"))
    for r in _rows(folder / "assignments.csv", ASSIGN_ALIASES):
        if r.get("principal") and r.get("role"):
            end = r.get("end", "")
            d.assignments.append(Assignment(r["principal"], r["role"], kind(r.get("kind")), principal_type(r.get("type")), parse_dt(r.get("start")),
                                            None if not end or _norm(end) in ("permanent", "never", "none") else parse_dt(end), r.get("scope") or "/"))
    f = folder / "activations.csv"
    if f.exists():
        for r in _rows(f, ACTIVATION_ALIASES):
            t = parse_dt(r.get("time"))
            if t and r.get("principal") and r.get("role"):
                d.activations.append(Activation(t, r["principal"], r["role"], hours(r.get("hours")), r.get("justification", ""), r.get("ticket", "")))
        d.activations.sort(key=lambda a: a.time)
    f = folder / "policies.csv"
    if f.exists():
        for r in _rows(f, POLICY_ALIASES):
            if r.get("role"):
                d.policies[r["role"]] = Policy(r["role"], hours(r.get("max_hours")) or 8.0, yes(r.get("mfa")), yes(r.get("justification")), yes(r.get("ticket")),
                                               yes(r.get("approval")))
    f = folder / "accounts.csv"
    if f.exists():
        for r in _rows(f, ACCOUNT_ALIASES):
            if r.get("principal"):
                en = r.get("enabled", "")
                d.accounts[r["principal"].lower()] = Account(r["principal"], yes(en) if en else True, r.get("user_type") or "Member", parse_dt(r.get("last_signin")),
                                                             parse_dt(r.get("created")))
    d.sources = {"assignments.csv": len(d.assignments)}
    for name, n in (("activations.csv", len(d.activations)), ("policies.csv", len(d.policies)), ("accounts.csv", len(d.accounts))):
        if (folder / name).exists():
            d.sources[name] = n
    return d
