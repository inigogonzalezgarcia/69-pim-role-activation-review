"""The review. First standing access: privileged roles held permanently instead of through PIM, service principals and
guests with privileged roles, too many Global Administrators, and roles left on disabled or unused accounts. Then the
activations of the period: reasons that say nothing, long windows on critical roles, people who activate the same role
every day, and eligible roles nobody activates. Then each role's PIM settings: MFA, approval, justification and the
longest window on the critical roles. Then the emergency (break-glass) accounts: at least two, tested, and not used for
everyday work. Each finding has a severity, an owner and a due date; a score; decisions."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import Data, _norm

AREAS = {"standing": "Standing access", "activations": "Activations", "settings": "Role settings", "breakglass": "Emergency accounts"}
SEV = {"RED": 0, "AMBER": 1}
PRINCIPAL_CODES = ("PERMANENT-ACTIVE", "SERVICE-PRINCIPAL", "GUEST-PRIVILEGED", "INACTIVE-ACCOUNT", "WEAK-JUSTIFICATION", "LONG-ACTIVATION", "UNUSED-ELIGIBLE")
GA = "global administrator"
WEAK = {"", ".", "-", "x", "n/a", "na", "admin", "work", "task", "tasks", "test", "bau", "support", "fix", "access", "needed", "ok"}


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    principals: list[dict] = field(default_factory=list)
    roles: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    start: datetime | None = None
    score: float = 0.0
    status: str = "GREEN"
    in_scope: int = 0


def pl(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def short(p: str) -> str:
    return p.split("@")[0] if "#ext#" not in p.lower() else p.split("#")[0]


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    rv.start = s.review - timedelta(days=s.days)
    today = s.review.date()
    critical = {_norm(r) for r in s.critical_roles}
    listed = {_norm(r) for r in s.privileged_roles}
    privileged = (lambda role: _norm(role) in listed or _norm(role) in critical) if listed else (lambda role: "reader" not in _norm(role))
    bg = {p.lower() for p in s.break_glass}
    tests = {str(x)[:10] for x in s.break_glass_tests}

    def add(f: Finding):
        f.due = f.due or datetime.combine(today + timedelta(days=6 if f.severity == "RED" else 24), time(17, 0))
        rv.findings.append(f)

    def acct(p):
        return d.accounts.get(p.lower())

    priv = [a for a in d.assignments if privileged(a.role)]
    people = sorted({a.principal for a in priv if a.principal.lower() not in bg}, key=str.lower)
    rv.in_scope = len(people)
    bad = defaultdict(set)
    period = [x for x in d.activations if rv.start <= x.time <= s.review]

    # --- standing access
    perm = defaultdict(list)
    for a in priv:
        if a.kind == "Active" and a.permanent and a.principal.lower() not in bg and a.type != "ServicePrincipal":
            perm[a.role].append(a)
            bad[a.principal].add("PERMANENT-ACTIVE")
    for role, xs in sorted(perm.items(), key=lambda kv: (_norm(kv[0]) not in critical, kv[0])):
        add(Finding("PERMANENT-ACTIVE", "RED" if _norm(role) in critical else "AMBER", "standing", role,
                    f"{pl(len(xs), 'account')} with the role active permanently instead of eligible through PIM: " + _list(short(a.principal) for a in xs),
                    own["identity"], None, "Convert the assignments to eligible with an end date, so the role is there only while it is activated"))
    for a in priv:
        if a.type == "ServicePrincipal":
            bad[a.principal].add("SERVICE-PRINCIPAL")
            add(Finding("SERVICE-PRINCIPAL", "RED" if _norm(a.role) in critical else "AMBER", "standing", a.principal,
                        f"A service principal (an app) holds {a.role}" + (" permanently" if a.permanent else "") + ": PIM, MFA and approval do not apply to it, "
                        "and anyone with its secret or certificate holds the role",
                        own["security"], None, "Give the app the API permissions it needs instead of a directory role, or the narrowest role, and rotate its credentials"))
    guests = defaultdict(list)
    for a in priv:
        ac = acct(a.principal)
        if (ac and ac.guest) or "#ext#" in a.principal.lower():
            guests[a.principal].append(a)
            bad[a.principal].add("GUEST-PRIVILEGED")
    for p, xs in sorted(guests.items()):
        add(Finding("GUEST-PRIVILEGED", "RED", "standing", short(p),
                    f"A guest account from another organisation holds {_list(f'{a.role} ({a.kind.lower()})' for a in xs)}: its sign-in and MFA are controlled by its own tenant",
                    own["identity"], None, "Give the person a member account with PIM in this tenant if the work goes on, or remove the role"))
    ga = sorted({a.principal for a in priv if _norm(a.role) == GA and a.principal.lower() not in bg and a.kind in ("Eligible", "Active")}, key=str.lower)
    if len(ga) > s.max_global_admins:
        add(Finding("GLOBAL-ADMINS", "AMBER", "standing", "Global Administrator",
                    f"{pl(len(ga), 'account')} besides the emergency accounts can be Global Administrator (eligible or active), against a limit of {s.max_global_admins}: "
                    + _list((short(p) for p in ga), 10),
                    own["identity"], None, "Move each one to the narrowest role that does the job (Exchange, Intune, User, Security Administrator…)"))
    inactive = []
    for p in people:
        ac = acct(p)
        if not ac:
            continue
        if not ac.enabled:
            inactive.append((p, "disabled"))
        elif not ac.last_signin or (s.review - ac.last_signin).days > s.stale_days:
            inactive.append((p, f"no sign-in since {ac.last_signin:%d %b %Y}" if ac.last_signin else "never signed in"))
    for p, _ in inactive:
        bad[p].add("INACTIVE-ACCOUNT")
    if inactive:
        add(Finding("INACTIVE-ACCOUNT", "AMBER", "standing", "Accounts not in use",
                    f"{pl(len(inactive), 'account')} with privileged roles that are disabled or have not signed in for {s.stale_days} days: "
                    + _list(f"{short(p)} ({why})" for p, why in inactive),
                    own["identity"], None, "Remove their role assignments; a disabled account with a role is one reactivation away from being an admin"))

    # --- activations
    weak = [x for x in period if len(x.justification.strip()) < s.min_justification or _norm(x.justification) in WEAK]
    by_p = Counter(x.principal for x in weak)
    for p, n in by_p.items():
        if n >= 3:
            bad[p].add("WEAK-JUSTIFICATION")
    if weak:
        add(Finding("WEAK-JUSTIFICATION", "AMBER", "activations", "Justifications",
                    f"{pl(len(weak), 'activation')} of {len(period)} with a reason that says nothing ({_list(sorted({repr(x.justification.strip()) for x in weak}), 5)}); "
                    f"most from " + _list(f"{short(p)} ({n})" for p, n in by_p.most_common(5)),
                    own["managers"], None, "Ask for the ticket or the task in the reason, and turn on the ticket requirement for the critical roles"))
    long_ = [x for x in period if _norm(x.role) in critical and x.hours > s.max_hours]
    for x in long_:
        bad[x.principal].add("LONG-ACTIVATION")
    if long_:
        add(Finding("LONG-ACTIVATION", "AMBER", "activations", "Long windows",
                    f"{pl(len(long_), 'activation')} of critical roles for more than {s.max_hours:g} hours: "
                    + _list(f"{short(x.principal)}, {x.role}, {x.hours:g} h on {x.time:%d %b}" for x in long_),
                    own["security"], None, f"Lower the role setting to {s.max_hours:g} hours; a longer job can activate again"))
    pairs = Counter((x.principal, x.role) for x in period)
    for (p, role), n in sorted(pairs.items(), key=lambda kv: -kv[1]):
        if n >= s.frequent:
            add(Finding("FREQUENT-ACTIVATION", "AMBER", "activations", short(p),
                        f"Activated {role} {n} times in {s.days} days, about {n / (s.days / 7):.0f} a week: the role is part of the daily job",
                        own["managers"], None, "Find the narrower role that covers the daily work and keep the big one for the rare tasks"))
    unused = []
    for a in priv:
        if a.kind == "Eligible" and a.principal.lower() not in bg and (not a.start or (s.review - a.start).days >= s.days) and (a.principal, a.role) not in pairs:
            unused.append(a)
            bad[a.principal].add("UNUSED-ELIGIBLE")
    if unused:
        add(Finding("UNUSED-ELIGIBLE", "AMBER", "activations", "Eligible and never used",
                    f"{pl(len(unused), 'eligible assignment')} not activated once in {s.days} days: " + _list((f"{short(a.principal)} ({a.role})" for a in unused), 8),
                    own["managers"], None, "Remove the eligibility; the person can ask for it again through an access request"))

    # --- role settings
    for role in sorted({a.role for a in priv}, key=lambda r: (_norm(r) not in critical, r)):
        pol = d.policies.get(role)
        holders = {a.principal for a in priv if a.role == role}
        acts = sum(1 for x in period if x.role == role)
        rv.roles.append({"role": role, "critical": "yes" if _norm(role) in critical else "", "eligible": sum(a.kind == "Eligible" for a in priv if a.role == role),
                         "active": sum(a.kind == "Active" for a in priv if a.role == role), "permanent": sum(a.kind == "Active" and a.permanent for a in priv if a.role == role),
                         "activations": acts, "max_hours": f"{pol.max_hours:g}" if pol else "", "mfa": ("yes" if pol.mfa else "no") if pol else "",
                         "approval": ("yes" if pol.approval else "no") if pol else "", "holders": len(holders)})
        if not pol or _norm(role) not in critical:
            continue
        gaps = []
        if not pol.mfa:
            add(Finding("SETTING-NO-MFA", "RED", "settings", role, "Activating it does not ask for MFA: a stolen password plus an eligible assignment is enough to hold the role",
                        own["security"], None, "Require Azure MFA on activation (or an authentication context with phishing-resistant MFA)"))
        if not pol.approval and _norm(role) in (GA, "privileged role administrator"):
            gaps.append("no approval")
        if not pol.justification:
            gaps.append("no justification")
        if pol.max_hours > s.max_hours:
            gaps.append(f"windows of up to {pol.max_hours:g} hours")
        if gaps:
            add(Finding("SETTING-WEAK", "AMBER", "settings", role, f"The PIM settings allow {_list(gaps)} on a critical role",
                        own["security"], None, "Require approval for Global and Privileged Role Administrator, a justification, and a window of "
                        f"{s.max_hours:g} hours at most"))

    # --- emergency accounts
    ok_bg = sorted({a.principal for a in d.assignments if a.principal.lower() in bg and _norm(a.role) == GA and a.kind == "Active" and a.permanent}, key=str.lower)
    if len(ok_bg) < 2:
        add(Finding("BREAK-GLASS-COUNT", "RED", "breakglass", "Emergency accounts",
                    f"{pl(len(ok_bg), 'emergency account')} with Global Administrator active permanently" + (f" ({_list(ok_bg)})" if ok_bg else "")
                    + ": with fewer than two, one locked account or one lost key leaves nobody able to get back in",
                    own["security"], datetime.combine(today + timedelta(days=1), time(17, 0)), "Keep two cloud-only emergency accounts with permanent Global Administrator, "
                    "excluded from Conditional Access that could lock them out, with phishing-resistant credentials kept apart"))
    for p in sorted(bg):
        ac = acct(p)
        name = ac.principal if ac else p
        if not ac or not ac.last_signin or (s.review - ac.last_signin).days > s.test_days:
            add(Finding("BREAK-GLASS-UNTESTED", "AMBER", "breakglass", short(name),
                        ("Never signed in to" if not ac or not ac.last_signin else f"Last signed in to on {ac.last_signin:%d %b %Y}")
                        + f": nobody has checked in the last {s.test_days} days that the account and its credential still work",
                        own["security"], None, "Test it now (sign in, check the role, sign out) and put the next test in the calendar"))
        elif ac.last_signin >= s.review - timedelta(days=30) and f"{ac.last_signin:%Y-%m-%d}" not in tests:
            add(Finding("BREAK-GLASS-USED", "AMBER", "breakglass", short(name),
                        f"Signed in to on {ac.last_signin:%a %d %b %H:%M}, a day that is not one of the planned tests: someone used the emergency account",
                        own["security"], datetime.combine(today + timedelta(days=1), time(17, 0)),
                        "Find out who and why from the sign-in and audit logs; if it was not an emergency, change its credential"))

    # --- principals, score and decisions
    acts_by = Counter(x.principal for x in period)
    for p in people:
        ac = acct(p)
        xs = [a for a in priv if a.principal == p]
        rv.principals.append({"principal": p, "type": xs[0].type if xs else "", "guest": "yes" if (ac and ac.guest) or "#ext#" in p.lower() else "",
                              "enabled": ("yes" if ac.enabled else "no") if ac else "", "last_signin": f"{ac.last_signin:%Y-%m-%d}" if ac and ac.last_signin else "",
                              "roles": "; ".join(f"{a.role} ({a.kind.lower()}{', permanent' if a.permanent and a.kind != 'Eligible' else ''})" for a in xs),
                              "activations": acts_by.get(p, 0), "findings": " ".join(c for c in PRINCIPAL_CODES if c in bad[p])})
    rv.principals.sort(key=lambda x: (not x["findings"], x["principal"].lower()))
    rv.roles.sort(key=lambda x: (not x["critical"], -x["holders"], x["role"]))
    healthy = [p for p in people if not bad[p]]
    rv.score = round(100 * len(healthy) / len(people), 1) if people else 100.0

    def dec(t, detail, owner, due):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": due})

    def has(*codes):
        return [f for f in rv.findings if f.code in codes]

    def heads(*codes):
        return "; ".join(f"{f.subject}: {f.text.split(':')[0]}" if f.code not in ("SERVICE-PRINCIPAL", "GUEST-PRIVILEGED") else f"{f.subject}" for f in has(*codes))
    soon = datetime.combine(today + timedelta(days=6), time(17, 0))
    if has("BREAK-GLASS-COUNT", "BREAK-GLASS-USED", "BREAK-GLASS-UNTESTED"):
        dec("Check the emergency accounts", _list(f"{f.subject} ({f.code.split('-')[-1].lower()})" for f in has("BREAK-GLASS-COUNT", "BREAK-GLASS-USED", "BREAK-GLASS-UNTESTED")),
            own["security"], datetime.combine(today + timedelta(days=1), time(17, 0)))
    if has("PERMANENT-ACTIVE", "SERVICE-PRINCIPAL", "GUEST-PRIVILEGED"):
        dec("Remove the standing access", _list(dict.fromkeys(f.subject for f in has("PERMANENT-ACTIVE", "SERVICE-PRINCIPAL", "GUEST-PRIVILEGED")), 8), own["identity"], soon)
    if has("SETTING-NO-MFA", "SETTING-WEAK"):
        dec("Tighten the PIM settings of the critical roles", _list(dict.fromkeys(f.subject for f in has("SETTING-NO-MFA", "SETTING-WEAK"))), own["security"], soon)
    if has("GLOBAL-ADMINS"):
        n = len(ga)
        dec(f"Bring the Global Administrators down from {n} to {s.max_global_admins}", "Move each to the narrowest role that does the job", own["identity"], soon + timedelta(days=7))
    if has("UNUSED-ELIGIBLE", "INACTIVE-ACCOUNT"):
        dec("Remove the roles nobody uses", "; ".join(f.text.split(":")[0] for f in has("INACTIVE-ACCOUNT", "UNUSED-ELIGIBLE")), own["managers"], soon + timedelta(days=7))
    if has("WEAK-JUSTIFICATION", "LONG-ACTIVATION", "FREQUENT-ACTIVATION"):
        dec("Ask for real reasons, shorter windows and smaller daily roles",
            "; ".join(dict.fromkeys(f.text.split(":")[0].split(" (")[0] if f.code != "FREQUENT-ACTIVATION" else f"{f.subject} " + f.text.split(" in ")[0].replace("Activated", "activated", 1)
                                    for f in has("WEAK-JUSTIFICATION", "LONG-ACTIVATION", "FREQUENT-ACTIVATION"))),
            own["managers"], soon + timedelta(days=18))

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def summary(d: Data, rv: Review) -> dict:
    period = [x for x in d.activations if rv.start <= x.time <= d.settings.review]
    priv = rv.principals
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "principals": rv.in_scope,
            "healthy": sum(1 for x in priv if not x["findings"]), "permanent": sum("PERMANENT-ACTIVE" in x["findings"] for x in priv),
            "activations": len(period), "roles": len(rv.roles),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"),
            "decisions": len(rv.decisions)}
