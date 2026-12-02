# Running the PIM role activation review

## Every quarter

1. Export the role assignments, the activations, the role settings and the accounts with `scripts/export_pim.py`
   (read-only).
2. Add the emergency accounts and the dates they were tested to `settings.json`, then run
   `python -m pimreview review data --out output` and open `output/report.html`.
3. Start with the emergency accounts: an emergency account used on a day that was not a test is an incident until
   someone explains it.
4. Take `pim-pack.md` to the identity and security review; each decision gets an owner and a date.
5. Keep the score as `previous_score` for next time.

## When an emergency account was used

Look at the sign-in logs for that account and day (IP address, device, application) and the audit logs for what it
changed. If it was a real emergency, write it down with the ticket and check the account still has its credential kept
apart. If it was not, change the credential, find out why someone needed it and fix that access instead.

## When a role is active permanently

Convert the assignment to eligible with an end date, so the person activates it when needed. Check first that nothing
depends on it being permanent (a script run as that user, a mailbox delegated through the role). The exceptions are the
emergency accounts, which keep Global Administrator active permanently on purpose.

## When a service principal or a guest holds a role

- An app with a directory role is outside PIM, MFA and approval: anyone with its secret or certificate is that role.
  Give it the Microsoft Graph application permissions it needs instead, or the narrowest role, and rotate its
  credentials.
- A guest's sign-in and MFA are run by its own organisation. If the work goes on, give the person a member account
  here, eligible through PIM; if not, remove the role.

## When someone activates the same role every day

The role is part of the daily job and too big for it. Look at what the activations were for (the reasons, the audit
log) and find the smaller role that covers it: Exchange Recipient Administrator instead of Exchange Administrator,
Helpdesk Administrator instead of User Administrator, or a role scoped to an administrative unit.

## When reasons say nothing

Ask the role owners to remind their teams that the reason is the evidence of why the access was needed, then turn on
the ticket requirement for the critical roles so every activation points at a change or an incident.

## Tidying the eligible roles

Remove the eligible assignments nobody activated in the period and the roles on disabled or unused accounts. People
who need the role again ask for it through an access request, with an end date.

## What to keep as evidence

`pim-pack.md`, `findings.csv` and `actions.csv` for each review, the exports they came from (inside the organisation),
and the ticket for each emergency account test.
