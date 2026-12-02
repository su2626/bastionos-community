# ADR-0089: A second factor for every user

- Status: Accepted (decision of the product owner, 2026-11-22: on by
  default, can be turned off, and no second prompt where the identity
  provider already checks one)
- Date: 2026-11-22

## Context
Only holders of an administrative role had to enrol a second factor
(`BASTION_MFA_REQUIRE_ADMINS`, ADR-0022). A plain user signed in to the
console and the SSH gateway with a password alone, and the gateway then
opened privileged accounts on the servers that user's rules allow. The
internal penetration test reported it as PT-03
([PENTEST-2026-11](../security/PENTEST-2026-11.md)).

Many customers already have a second factor in their identity provider,
such as Keycloak with OTP or WebAuthn. Asking for BastionOS's own after
that would ask twice.

## Decision
- **`BASTION_MFA_REQUIRE_USERS`, on by default.** Every user must enrol
  a second factor, as administrators already must. The same flow is used:
  - a session without one is in `mfa_state: enroll`, and only the
    authenticator app can be set up from it;
  - the SSH gateway refuses with `MFA_ENROLL_REQUIRED` until the app is set
    up in the console;
  - the last factor cannot be removed;
  - a security key comes on top of the app (ADR-0056).

  `false` limits the requirement to administrators, as before.
- **No second prompt after a provider that checks one.** An OIDC or SAML
  provider has a setting for this: `mfa: provider` or `mfa: local`
  (ADR-0031, ADR-0058).
  - With `provider`, the default, the provider's sign-in stands for the
    second factor, and nothing more is asked. This is the case for a Keycloak with MFA.
  - With `local`, the BastionOS factor is asked after the provider.

  A directory (LDAP, ADR-0030) checks only a password, so its users enrol
  like local users.
- **Security keys stay for administrators.** `BASTION_MFA_REQUIRE_ADMIN_KEYS`
  (ADR-0062) still applies only to holders of an administrative role.
- **No sealer, no requirement.** Seeds are sealed (ADR-0022, amended). The
  control plane refuses to start without its sealer while
  `BASTION_MFA_REQUIRE_ADMINS` or `BASTION_MFA_REQUIRE_USERS` is on.
- **Helm:** `controlplane.mfa.requireUsers`, default `true`. **Compose:**
  `BASTION_MFA_REQUIRE_USERS`, default `true`.

## Consequences
- **Upgrade.** After an upgrade, users without a second factor must set
  one up at their next console sign-in. Until then, their SSH sign-ins
  are refused with `MFA_ENROLL_REQUIRED`, which tells them to do it in the
  console. The release notes must say so. An installation that wants
  time first sets `BASTION_MFA_REQUIRE_USERS=false`.
- **Scripts.** A script that signs in with a person's password now needs
  that person's second factor too. Connection tokens of the database
  gateway are not affected: a person gets them from a session that
  already gave its second factor. API tokens come later (EP-IAM-07).
- **Not in this change.** Signing in with a security key alone, without
  an authenticator app, is left for later (ADR-0062).
