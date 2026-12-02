# PIM Role Activation Review

The question for the identity and security review every quarter: who can become an administrator in Entra ID, how, and
is the way they do it still just-in-time? It reads every eligible and active role assignment, the PIM activations of
the last 90 days, each role's PIM settings and the accounts behind the roles, and puts together:

- **Standing access:** roles active permanently instead of eligible through PIM, apps (service principals) and guests with privileged roles, more Global Administrators than the limit, and roles left on disabled or unused accounts.
- **Activations:** reasons that say nothing ("BAU", "admin", "."), critical roles activated for a whole day, people who activate the same big role every day, and eligible roles nobody activated in 90 days.
- **Role settings:** critical roles that do not ask for MFA on activation, Global Administrator with no approval, and windows longer than the limit.
- **Emergency accounts:** at least two break-glass accounts with Global Administrator, tested recently, and not signed in to outside a planned test.

Every finding has an owner and a due date, the share of privileged accounts with no finding is the **score**, the
choices (check the emergency accounts, remove the standing access, tighten the PIM settings, bring the Global
Administrators down, remove the roles nobody uses, ask for real reasons) become **decisions**, and `pim-pack.md` is the
page for the review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only Python script exports
everything it reads from Microsoft Graph.

It sits next to [62-conditional-access-policy-review](https://github.com/inigogonzalezgarcia/62-conditional-access-policy-review),
for the Conditional Access policies, [37-iam-access-review](https://github.com/inigogonzalezgarcia/37-iam-access-review),
for joiners, movers and leavers, and [27-m365-tenant-governance-review](https://github.com/inigogonzalezgarcia/27-m365-tenant-governance-review),
for the tenant as a whole.

![Report generated from the demo data](docs/report.webp)

## Why

PIM is switched on in most tenants. What drifts is how it is used:

- three people still hold Global Administrator permanently "until the migration finishes", two years after it finished;
- a backup app was given Global Administrator to get it working, and its secret is in a config file;
- one administrator activates Exchange Administrator 58 times in a quarter: the role is part of the daily job and too big for it;
- a third of the activations of one team give "BAU" as the reason;
- an emergency account was signed in to on a Friday afternoon, and nobody had a test planned.

The review reads the assignments, the activations, the settings and the accounts together, and turns them into a short
list of decisions. The limits are in `settings.json`; the rules are in `pimreview/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Standing access | PERMANENT-ACTIVE | A role active permanently instead of eligible | RED for a critical role, AMBER otherwise |
| Standing access | SERVICE-PRINCIPAL, GUEST-PRIVILEGED | An app with a directory role; a guest with a privileged role | RED for a critical role or a guest |
| Standing access | GLOBAL-ADMINS, INACTIVE-ACCOUNT | More Global Administrators than the limit; roles on disabled or unused accounts | AMBER |
| Activations | WEAK-JUSTIFICATION, LONG-ACTIVATION | Reasons that say nothing; critical roles activated for longer than the limit | AMBER |
| Activations | FREQUENT-ACTIVATION, UNUSED-ELIGIBLE | The same role activated every day; eligible and never activated | AMBER |
| Role settings | SETTING-NO-MFA | A critical role activated without MFA | RED |
| Role settings | SETTING-WEAK | No approval for Global or Privileged Role Administrator, no justification, a long window | AMBER |
| Emergency accounts | BREAK-GLASS-COUNT | Fewer than two emergency accounts with Global Administrator | RED |
| Emergency accounts | BREAK-GLASS-UNTESTED, BREAK-GLASS-USED | Not tested recently; signed in to on a day that was not a test | AMBER, the second due the next day |

The limits are this tool's example of an organisation's own, not Microsoft's defaults or a standard. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, each privileged role with its settings, every account with a finding |
| `pim-pack.md` | One page for the review: result, decisions, red and amber findings, the roles table, headlines |
| `principals-review.csv` | Each privileged account with its type, state, last sign-in, roles, activations and findings |
| `roles.csv` | Each privileged role with its holders, eligible, active and permanent assignments, activations and PIM settings |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/69-pim-role-activation-review.git
cd 69-pim-role-activation-review
python -m pimreview demo
```

Open `output/report.html` and `output/pim-pack.md`.

### The demo data

The demo is a made-up asset manager, Woodgrove Financial Services, with offices in Madrid and Lisbon, reviewing its
Entra ID privileged roles on Wednesday 2 December 2026: 80 role assignments across 14 roles, 355 PIM activations in 90
days, the PIM settings of 15 roles and 54 accounts, two of them emergency accounts.

Everything is fictional: the company, the names, the partner and the figures. The problems are placed on purpose:

- **Standing access:** three people hold Global Administrator permanently (one of them a legacy admin account not signed in since March), two Exchange, three Intune and four Helpdesk Administrators are permanent too; a backup connector app holds Global Administrator and an HR sync app User Administrator; a consultant's guest account is eligible for Application Administrator; eight accounts can be Global Administrator against a limit of four; two leavers are disabled but still eligible.
- **Activations:** 28 activations with a reason that says nothing, most from four people; Security Administrator activated for 24 hours 14 times; one administrator activated Exchange Administrator 58 times; 15 eligible assignments never activated.
- **Role settings:** Exchange Administrator does not ask for MFA on activation; Global Administrator needs no approval; Security Administrator allows 24-hour windows.
- **Emergency accounts:** one was signed in to on Friday 27 November, not a planned test; the other was last tested in June.

The result: **RED**; 18 of 52 privileged accounts (34.6 %) with no finding, 23.7 points down on the last review; 5 red
and 13 amber findings and 6 decisions.

## Use it with your own data

1. Get a Microsoft Graph access token with read-only permissions (`RoleManagement.Read.Directory`, `RoleManagementPolicy.Read.Directory`, `User.Read.All`, `AuditLog.Read.All`) and export:
   ```bash
   export GRAPH_TOKEN=...
   python scripts/export_pim.py --out data
   ```
2. Add the emergency accounts (`break_glass`) and the dates they were tested (`break_glass_tests`) to `data/settings.json`, adjust the critical roles, the limits and the owners, then build the outputs:
   ```bash
   python -m pimreview review data/
   ```

The export reads the documented v1.0 endpoints, but it has not been run against every tenant setup (administrative
units, groups eligible for roles): check the output against your own tenant before relying on it.
[docs/review-runbook.md](docs/review-runbook.md) has the quarterly cycle and what to do when an emergency account was
used, a role is permanent, an app or a guest holds a role, or someone activates the same role every day.

The exports contain user names and the reasons people typed. Keep them inside your organisation:

- real files at the top level (`assignments*.csv`, `activations*.csv`, `policies*.csv`, `accounts*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed;
- the token is read from the environment, never written to a file.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

13 tests: durations in hours and ISO 8601, assignment kinds, principal types and dates; a healthy tenant with no findings; permanent roles, apps and guests; Global Administrators over the limit without the emergency accounts; disabled and unused accounts; weak reasons, long windows and daily activations; eligible roles never used; the role settings; the emergency accounts; the score, the status and the decisions; other column names and missing files; the demo end to end; and a deterministic demo.

## Next steps

- Run it every quarter and keep the score as `previous_score`.
- Add the Azure resource roles and the groups managed by PIM next to the directory roles.
- Read the audit log for what each long or unexplained activation changed.
- Open a ticket for each red finding in the identity team's queue.

## Background

Built from my work on identity and Microsoft 365:

- Global Administrator of a Microsoft 365 tenant, with PIM and just-in-time access to the admin roles;
- Entra ID: roles, Conditional Access, SAML applications and app registrations.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own critical roles, limits and owners;
- Azure resource roles and PIM for groups;
- the pack in your team's wiki or ticketing tool;
- tickets opened from the red findings.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
