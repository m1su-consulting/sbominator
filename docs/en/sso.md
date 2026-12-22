# Single sign-on and group sync

*Svenska: [sso.md](../sso.md)*

SBOMinator signs people in with OpenID Connect and gives them roles from their groups. It works the way
GitLab's LDAP and OIDC group sync does:

* **Group links.** An administrator links a group to a role on the **Admin** page, for example
  `sbominator-security` → security. A user gets every role of every link that matches their groups
  ([ADR 0013](project/adr/0013-combinable-roles.md)). People in no linked group cannot sign in with SSO.
* **At every sign-in** the user's role and admin rights are set from their groups again.
* **Group sync** (optional, like GitLab's hourly LDAP group sync) reads groups straight from Keycloak or
  Active Directory. It runs at sign-in and every hour in the worker. It updates roles and **blocks** users
  who left every linked group, or were disabled or deleted in the directory. A blocked user's open session
  stops working at once. They are unblocked when they are back in a linked group. If the directory cannot be
  reached, nothing changes and nobody is blocked.

## Roles

| Role / right | Can |
|--------------|-----|
| `security` | Allow and block packages, versions and namespaces, and import decisions. Gets dependency and vulnerability notifications. |
| `license` | Approve and forbid licences, for all projects or per project. |
| `admin` | Manage users, group links, API keys and settings. Makes no decisions. |
| `read` | See and filter everything: dependencies, projects and history. Changes nothing. |

Roles combine: someone in both the security and the license group can do both. Everyone signed in can read.
`owner` and `reporter`, the names from before 1.0, still work as security and read until 2.0.

The settings below are shown as environment variables. They work just as well in the config file
(`[oidc] issuer`, `[ldap] url`, `[group_sync] source`, ...; see [config.example.toml](../../config.example.toml)),
and secrets such as `SBOMINATOR_OIDC_CLIENT_SECRET` and `SBOMINATOR_LDAP_BIND_PASSWORD` can be files in
`/run/secrets`.

## The root account

The first start creates a local `root` account with every role, as in GitLab. Its password is
`SBOMINATOR_INITIAL_ROOT_PASSWORD`; without it root has no password until you run
`docker compose exec api python -m sbominator.cli set-password root` (no secret is ever written to a log). Use it to
sign in before any group is linked and add the first group links. Root needs no group, cannot be
deactivated, and can sign in with its password even when `SBOMINATOR_LOCAL_LOGIN=false` (through
**Sign in as root** on the sign-in page, or straight at the address `/login/local`). Set `SBOMINATOR_ROOT_LOGIN=false` to lock it out as well. Forgot
the password: `python -m sbominator.cli set-password root`.

## Sign-in with OIDC

Register SBOMinator as a confidential client (authorization code flow) with this redirect URI:
`https://<your host>/login/oidc/callback`. Also register `https://<your host>/login?signed_out=1` as a
*post logout redirect URI*. Signing out of SBOMinator then signs out at the provider too, so the next SSO sign-in
asks who you are (turn it off with `SBOMINATOR_OIDC_LOGOUT=false`).

```
SBOMINATOR_OIDC_ISSUER=https://sso.example.com/realms/acme
SBOMINATOR_OIDC_CLIENT_ID=sbominator
SBOMINATOR_OIDC_CLIENT_SECRET=...
# Members of these groups are administrators even without a link: the way in on a fresh install.
SBOMINATOR_SSO_ADMIN_GROUPS=sbominator-admins
# When SSO works, turn off password sign-in (local accounts stop working):
# SBOMINATOR_LOCAL_LOGIN=false
```

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_OIDC_ISSUER` | empty | Turns SSO on. Must match the provider's `issuer` exactly. |
| `SBOMINATOR_OIDC_CLIENT_ID` / `_CLIENT_SECRET` | empty | |
| `SBOMINATOR_OIDC_SCOPES` | `openid profile email` | Add a scope if your provider only sends groups with one. |
| `SBOMINATOR_OIDC_USERNAME_CLAIM` | `preferred_username` | |
| `SBOMINATOR_OIDC_GROUPS_CLAIM` | `groups` | Where the groups are in the ID token. |
| `SBOMINATOR_SSO_ADMIN_GROUPS` | empty | Comma-separated groups whose members are always administrators. |
| `SBOMINATOR_OIDC_BUTTON_LABEL` | `Sign in with SSO` | |
| `SBOMINATOR_SSO_AUTO_REDIRECT` | `false` | `true`: sign-in goes straight to SSO, without SBOMinator's sign-in page. Username and password (root) are at `/login/local`. See [Straight to SSO](#straight-to-sso-and-kerberos-with-smart-cards). |
| `SBOMINATOR_OIDC_REDIRECT_URI` | from the request | Set it if a proxy hides the real host name. |
| `SBOMINATOR_OIDC_LOGOUT` | `true` | Signing out of SBOMinator signs out at the provider too (OIDC RP-initiated logout). |
| `SBOMINATOR_LOCAL_LOGIN` | `true` | Username and password sign-in. |
| `SBOMINATOR_ROOT_LOGIN` | `true` | Root may sign in with its password even when local sign-in is off. |
| `SBOMINATOR_INITIAL_ROOT_PASSWORD` | empty | Root's password on first start; empty leaves root without one until `set-password root`. |
| `SBOMINATOR_GROUP_SYNC` | empty | `keycloak` or `ldap`. Empty uses only the groups in the token. |
| `SBOMINATOR_GROUP_SYNC_INTERVAL_MINUTES` | 60 | |

The ID token is verified before anything in it is used: signature (the provider's JWKS, RSA/ECDSA only),
issuer, audience, expiry and nonce. The flow uses PKCE. An SSO identity is never attached to an existing
local account with the same username.

## Straight to SSO, and Kerberos with smart cards

With `SBOMINATOR_SSO_AUTO_REDIRECT=true` (`[sso] auto_redirect = true` in config.toml) SBOMinator's sign-in page
is not shown. Someone who is not signed in goes straight to SSO and then back to the page they wanted.

- **Root and other local accounts** sign in with username and password at `https://<your host>/login/local`. It is
  the way in when SSO doesn't work. With `SBOMINATOR_LOCAL_LOGIN=false` only root can sign in there.
- **Signing out** shows the sign-in page saying *You are signed out*, instead of signing straight back in.
- The setting needs SSO turned on, or SBOMinator won't start.

**Without ever seeing a sign-in form.** When users sign in to their Windows computers with a smart card (for
example EFOS) or a password, they get a Kerberos ticket from AD. Keycloak can accept that ticket, so the SSO step
happens without anything being shown:

1. In AD: create a service account for Keycloak with the SPN `HTTP/<Keycloak's host name>` and a keytab for it
   (`ktpass`).
2. In Keycloak, under **User federation**, in the LDAP provider for AD: turn on **Allow Kerberos authentication**
   and give the Kerberos realm, `HTTP/<Keycloak's host name>@<REALM>` and the path to the keytab.
3. In the browsers: put Keycloak's address in the *Local intranet* zone, or in the `AuthServerAllowlist` group
   policy for Edge and Chrome, so the browser sends the ticket.
4. In SBOMinator: `SBOMINATOR_SSO_AUTO_REDIRECT=true`.

Someone opening SBOMinator then ends up signed in with their AD groups, after a quick redirect through Keycloak.
Without a ticket (a computer outside the domain) Keycloak shows its usual sign-in form. Microsoft Entra ID and ADFS
do the same with *Seamless SSO* and *Windows integrated authentication*.

## Keycloak

1. Create a client `sbominator`: client authentication on, standard flow on, valid redirect URI
   `https://<host>/login/oidc/callback`, valid post logout redirect URI `https://<host>/login?signed_out=1`.
2. Put the groups in the token: **Client scopes → sbominator-dedicated → Add mapper → Group Membership**,
   token claim name `groups`. With "Full group path" on, link groups by path (`/security/owners`). Either way
   a link may also use the plain group name. Subgroup members count as members of the parent group.
3. For group sync, turn on **Service accounts** for the client. Under **Service account roles**, give it
   `realm-management` → `view-users` and `query-groups`. Then set:

   ```
   SBOMINATOR_GROUP_SYNC=keycloak
   # worked out from the issuer; set it if Keycloak's admin API is elsewhere
   # SBOMINATOR_KEYCLOAK_ADMIN_URL=https://sso.example.com/admin/realms/acme
   ```

**Keycloak in front of Active Directory.** With AD connected as a User Federation (LDAP) provider and a
*group-ldap-mapper*, AD groups appear as Keycloak groups. Everything above then works with AD groups,
and Keycloak's own sync keeps them up to date.

## Active Directory (LDAP)

Use this when people sign in through a provider that cannot send groups, or when SBOMinator should ask AD
directly. Nested groups are followed (`LDAP_MATCHING_RULE_IN_CHAIN`) inside `SBOMINATOR_LDAP_GROUP_BASE`,
and accounts disabled in AD (`userAccountControl`) are blocked. Link groups by their CN, such as
`SBOM Owners`.

```
SBOMINATOR_GROUP_SYNC=ldap
SBOMINATOR_LDAP_URL=ldaps://dc1.corp.example:636
SBOMINATOR_LDAP_BIND_DN=CN=svc-sbominator,OU=Service,DC=corp,DC=example
SBOMINATOR_LDAP_BIND_PASSWORD=...
SBOMINATOR_LDAP_USER_BASE=OU=Users,DC=corp,DC=example
SBOMINATOR_LDAP_GROUP_BASE=OU=Groups,DC=corp,DC=example
# The SSO username must equal this attribute (e.g. set the username claim to match):
SBOMINATOR_LDAP_USERNAME_ATTRIBUTE=sAMAccountName   # or userPrincipalName
SBOMINATOR_LDAP_CA_BUNDLE=/etc/ssl/corp-ca.pem
```

`SBOMINATOR_LDAP_CA_BUNDLE` is only needed if the domain controllers' CA isn't already in
`SBOMINATOR_CA_BUNDLE` (see the installation guide, part 4), which covers Keycloak and every other connection
too. The URL's host name must be on the domain controller's certificate (e.g. `dc1.corp.example`, not
`dc1`). Plain `ldap://` only works with `SBOMINATOR_LDAP_START_TLS=true`, since AD refuses simple binds
without TLS.

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_LDAP_URL` | empty | `ldaps://` (recommended) or `ldap://` with `SBOMINATOR_LDAP_START_TLS=true`. |
| `SBOMINATOR_LDAP_BIND_DN` / `_BIND_PASSWORD` | empty | A read-only service account. |
| `SBOMINATOR_LDAP_USER_BASE` | empty | Where users are searched. |
| `SBOMINATOR_LDAP_GROUP_BASE` | empty | Only groups in here count, nested ones too. |
| `SBOMINATOR_LDAP_USERNAME_ATTRIBUTE` | `sAMAccountName` | |
| `SBOMINATOR_LDAP_USER_FILTER` | `(objectClass=person)` | |
| `SBOMINATOR_LDAP_ACTIVE_DIRECTORY` | `true` | Nested groups and disabled accounts. With `false`, `memberOf` is read as it is (OpenLDAP with the memberof overlay). |
| `SBOMINATOR_LDAP_START_TLS` | `false` | |
| `SBOMINATOR_LDAP_CA_BUNDLE` | empty | PEM file with the CA of the domain controllers. |

## Microsoft Entra ID

Issuer `https://login.microsoftonline.com/<tenant id>/v2.0`. Under **Token configuration → Add groups
claim**, choose security groups. Entra ID sends group **object ids**, so link those ids (shown on the
group's overview page). Someone in more than 200 groups gets no groups claim at all. To avoid that, limit the
claim to "Groups assigned to the application" and assign the SBOMinator groups to the app.

## A user recreated in Keycloak or AD

SBOMinator recognises an SSO user by their id at the provider (the OIDC `sub`), not by name. When a user is deleted
and created again in Keycloak or AD they get a new id, and sign-in is refused with "An account named … exists from
an earlier single sign-on". That way nobody can take over an account just by getting the same username.

If it is the same person: click **Reset SSO link** on the user under **Admin → Users**. The next sign-in with that
username is then linked to the account, which keeps its history. Both steps go into the audit log.

## Run a sync by hand

```
python -m sbominator.cli group-sync
```

Or use **Sync now** on the Admin page. Every change (role, admin rights, blocked, unblocked) is written to
the history.
