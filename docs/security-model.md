# Security model

How edged authenticates users, ends sessions and protects the node from lock-out.

## Roles

| Role | Can do |
|---|---|
| viewer | See everything, change nothing. |
| editor | Change rules, services and tunnels. Not users and not node settings. |
| admin | Everything, including users, node settings and OIDC configuration. |

The store refuses any write that would leave no enabled admin. You cannot delete, demote or disable yourself. Admin writes re-check the caller's current role at commit time.

## Sessions

Every request resolves the live user, so a changed role, a disabled account or a deleted account takes effect immediately. Each user also has a session epoch. Sessions are ended (all sessions of that user) on:

- role change
- disabling the account
- password change or reset (by the user or by an admin)
- TOTP enrolment or change
- an admin starting an OIDC re-link

A forced password change (after an admin-set password) is enforced server-side: until it is done, the session reaches nothing else, including the Grafana proxy. Users cannot reset their own password except through the verified self-service flow, which requires the current password. Admin-set passwords for other people must be changed at first login (service accounts excepted).

**Restarts.** Sessions live in memory. On a planned stop (update, restart) edged writes them to `sessions.json` in the state directory (mode 0600, token hashes only, never the tokens). The next start reads the file and deletes it at once. After a crash there is no file, so everyone signs in again, and a logout or revocation can never come back from an old file. Revocations are also enforced through the session epoch on every request.

## Login throttling

- Failed attempts are limited per source address and account (10 per 15 minutes; a success clears it) and per source across all accounts (60 per 15 minutes; never cleared).
- The per-account budget is reserved before the password hash is computed, so parallel guesses cannot exceed it.
- Password hashing (argon2) has a concurrency cap and an admission cap, so a flood cannot exhaust memory.
- TOTP: codes must be exactly 6 digits, a code can be used only once (replay guard), and enrolling or re-enrolling TOTP requires the password or a current code.
- Bad credentials look the same whether or not the user exists.

## OIDC / SSO

- **Identity binding.** An OIDC account is bound to the pair (issuer, subject), not to its name. A different subject or issuer under the same name is refused.
- **Verified email only.** An unverified email is never used as an account name or for linking.
- **Login CSRF.** A state cookie protects the callback. Return paths must be local; absolute and protocol-relative URLs are rejected.
- **Role source.** For OIDC accounts the identity provider is the source of truth for the role. A role change on login ends the user's old sessions. A local password on an OIDC account is cleared and never works.
- **Re-link.** If a person's identity at the provider changes, an admin marks the account for re-link. That ends its sessions and unbinds it, and the next successful SSO login binds the new identity once.
- **Policy changes need a local recovery admin.** Changing who may sign in or with which role (anything except the button label) is refused unless an enabled admin with a local password exists. It ends all SSO sessions, possibly your own, so that admin is the way back in if SSO stops working. The same rule stops you from demoting, disabling or deleting the last such admin while SSO is on.
- **Legacy accounts.** Accounts created before this binding existed have no subject. After an upgrade, such an account is linked once by name on its first SSO login, but only when the name is trustworthy: admin-created accounts only (auto-provisioning off), or a name that is the verified email or the subject. Otherwise login is refused and an admin must decide, by marking the account for re-link. Accepted residual risk: this one-time name-based link.

## Grafana SSO proxy

Grafana sits behind edged and is never exposed directly. edged checks the session cookie, then forwards the request with only the identity it resolved:

- Authorization, Cookie and any client-supplied `X-WEBAUTH-*` headers are stripped, so Basic auth and Grafana cookies cannot be used. Grafana's own login is off.
- The login passed to Grafana is an opaque ID derived from the account ID, not the username. A user named `admin` therefore cannot become Grafana's built-in admin, and a recreated account does not inherit old Grafana permissions.
- The edged role maps to the Grafana org role.
- No session, a disabled or deleted user, or a pending forced password change redirects to `/login`.

## Never-block protection

Manual blocks and proposals are refused if they overlap the never-block list, which covers the management ranges so an operator cannot cut themselves off:

- loopback and private ranges
- the node's own addresses
- ranges from the current and historical node configuration, and from firewall nodes that are currently active
- the admin networks set in the dashboard under **Settings → Node → Admin networks** (for example your office IP or a tunnel peer's public IP); edged's `--never-block` flag still works but is no longer needed

The list is evaluated live at block time, so addresses removed from the current config stay protected while an older config can still be rolled back to. IPv4-mapped IPv6 addresses are normalised first, and prefix width limits apply to manual blocks. Management ports are reserved in the firewall renderer and cannot be used by service rules. Node settings are admin-only. SSH is limited to the admin networks unless "keep SSH reachable from anywhere" is set.

The same ranges also protect against automatic blocks: threat-feed blocks, and any other XDP block overlapping the feed allowlist or a never-block range, are removed on save and after each feed batch. edge-sentry never blocks a never-block address, and groups IPv6 offences per /64 unless that would cover one.
