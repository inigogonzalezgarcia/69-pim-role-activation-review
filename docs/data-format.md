# Data format

Four CSV files and a `settings.json` in one folder. Only `assignments.csv` is required; without the others the review
leaves out the activations, the role settings or the account checks. Column names are forgiving (the aliases below, any
case), the delimiter can be a comma or a semicolon, and UTF-8 or UTF-16 files both work. `scripts/export_pim.py` writes
all four from Microsoft Graph.

## assignments.csv: who holds which role

One row per role assignment, eligible or active.

| Column | Aliases | What |
|---|---|---|
| Principal | UserPrincipalName, PrincipalName | The user's UPN, or the service principal's or group's name |
| PrincipalType | Type | User, ServicePrincipal or Group (`#microsoft.graph.servicePrincipal` also works) |
| Role | RoleName, RoleDefinition | The role's display name, e.g. Global Administrator |
| Assignment | AssignmentType, Kind | Eligible, Active (or Assigned); Activated for an active window that came from an eligible assignment |
| Start | StartDateTime | When the assignment starts |
| End | EndDateTime | When it ends; empty, `permanent` or `never` for a permanent assignment |
| Scope | DirectoryScope | `/` for the whole directory, or an administrative unit |

Rows of kind Activated are read but do not count as standing access: they are the windows an activation opened.

## activations.csv: the PIM activations of the period

| Column | Aliases | What |
|---|---|---|
| Time | CreatedDateTime, Activated | When the activation was requested |
| Principal | UserPrincipalName | Who activated |
| Role | RoleName | Which role |
| Hours | Duration, DurationHours | How long, as hours (`4`, `4.5`) or ISO 8601 (`PT4H`, `PT30M`, `P1D`) |
| Justification | Reason | The reason typed in |
| Ticket | TicketNumber | The ticket number, if the role asks for one |

Only the activations between the review date minus `days` and the review date count.

## policies.csv: each role's PIM settings

| Column | Aliases | What |
|---|---|---|
| Role | RoleName | The role |
| MaxHours | MaxActivationHours, MaximumDuration | The longest activation allowed (hours or ISO 8601) |
| RequireMFA | MFA | `true` if activating asks for MFA |
| RequireJustification | Justification | `true` if a reason is required |
| RequireTicket | Ticket | `true` if a ticket number is required |
| RequireApproval | Approval | `true` if an approver has to accept the activation |

Yes, true, 1, x, required and on all count as true.

## accounts.csv: the accounts behind the roles

| Column | Aliases | What |
|---|---|---|
| Principal | UserPrincipalName | The UPN, as in the other files |
| Enabled | AccountEnabled | `false` for a disabled account |
| UserType | Kind | Member or Guest (a UPN with `#EXT#` is a guest either way) |
| LastSignIn | LastSignInDateTime | The last sign-in |
| Created | CreatedDateTime | When the account was created |

## settings.json

| Setting | Default | What |
|---|---|---|
| organisation | Your organisation | Shown in the title |
| review | now | Date and time of the review |
| days | 90 | Activations looked at, and how old an eligible assignment must be to count as unused |
| privileged_roles | [] | The roles in scope; empty means every role except the readers |
| critical_roles | Global, Privileged Role, Privileged Authentication, Security, Conditional Access and Exchange Administrator | The roles with the strictest rules |
| break_glass | [] | The emergency accounts' UPNs |
| break_glass_tests | [] | Dates (YYYY-MM-DD) the emergency accounts were signed in to on purpose |
| test_days | 90 | An emergency account not signed in to for longer than this is untested |
| max_global_admins | 4 | Global Administrators allowed besides the emergency accounts |
| max_hours | 8 | Longest activation window for a critical role |
| min_justification | 15 | A shorter reason says nothing |
| frequent | 30 | Activations of one role by one person in the period that make it a daily role |
| stale_days | 90 | No sign-in for longer than this is an account not in use |
| score_amber, score_red | 90, 75 | Score limits for the status |
| previous_score | none | Last review's score, for the trend |
| owners | identity, security, managers | Who owns each kind of finding |

## The checks

| Area | Code | When | Severity |
|---|---|---|---|
| Standing access | PERMANENT-ACTIVE | A role active with no end date, outside the emergency accounts | RED for a critical role, AMBER otherwise |
| Standing access | SERVICE-PRINCIPAL | A service principal holds a directory role | RED for a critical role, AMBER otherwise |
| Standing access | GUEST-PRIVILEGED | A guest holds a privileged role, eligible or active | RED |
| Standing access | GLOBAL-ADMINS | More Global Administrators (eligible or active) than `max_global_admins`, emergency accounts left out | AMBER |
| Standing access | INACTIVE-ACCOUNT | A privileged account disabled or not signed in for `stale_days` | AMBER |
| Activations | WEAK-JUSTIFICATION | A reason shorter than `min_justification` or a word like "admin", "BAU" or "fix" | AMBER |
| Activations | LONG-ACTIVATION | A critical role activated for more than `max_hours` | AMBER |
| Activations | FREQUENT-ACTIVATION | One person activates one role `frequent` times or more | AMBER |
| Activations | UNUSED-ELIGIBLE | An eligible assignment at least `days` old never activated in the period | AMBER |
| Role settings | SETTING-NO-MFA | A critical role whose activation does not ask for MFA | RED |
| Role settings | SETTING-WEAK | A critical role with no justification, a window above `max_hours`, or no approval for Global or Privileged Role Administrator | AMBER |
| Emergency accounts | BREAK-GLASS-COUNT | Fewer than two emergency accounts with Global Administrator active permanently | RED, due the next day |
| Emergency accounts | BREAK-GLASS-UNTESTED | Not signed in to for `test_days` | AMBER |
| Emergency accounts | BREAK-GLASS-USED | Signed in to in the last 30 days on a day that is not in `break_glass_tests` | AMBER, due the next day |

RED findings are due in 6 days and AMBER in 24, at 17:00, unless the table says otherwise.

## The score

The share of privileged accounts (every principal with a privileged role, emergency accounts left out) with none of
these marks: PERMANENT-ACTIVE, SERVICE-PRINCIPAL, GUEST-PRIVILEGED, INACTIVE-ACCOUNT, LONG-ACTIVATION, UNUSED-ELIGIBLE,
or WEAK-JUSTIFICATION three times or more. The status is RED with any red finding or a score below `score_red`, AMBER
with any amber finding or a score below `score_amber`, and GREEN otherwise.
