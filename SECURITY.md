# Security policy

BastionOS controls privileged access: we take every report seriously and
thank those who make them responsibly.

## Reporting a vulnerability

Do **not** open a public issue, discussion or pull request for a
vulnerability. Report it privately, by either:

- GitHub's private vulnerability reporting: the **Security** tab of this
  repository, then **Report a vulnerability**; or
- e-mail to **contact@bastion-os.com**, with "SECURITY" in the subject.

Please include the version (`bastionos version`, or the image tag), the
deployment (Compose, Helm, air-gapped), the steps to reproduce, what an
attacker gains, and whether you have seen it exploited. Encrypt it if you
wish: ask for our key in a first message without details.

## What to expect

- An acknowledgement within 3 working days.
- A first assessment (confirmed or not, severity) within 10 working days.
- A fix in a patch release, as fast as its severity calls for, and an
  advisory (GitHub Security Advisory, with a CVE when it applies) once
  installations can be updated. We credit reporters who wish to be named.

We ask that you give us reasonable time to fix before disclosing, that you
do not access data that is not yours, and that you do not degrade others'
service. Research done in good faith along these lines will not be
pursued.

## Vulnerable dependencies

Dependencies (Go modules, npm packages, base images) are checked at each
change and each release. When one that BastionOS ships is found
vulnerable, counting from the day a fixed version is available upstream:

- critical: a patch release within 7 days;
- high: a patch release within 30 days;
- others: fixed in the next release.

A vulnerability that cannot be reached in BastionOS is recorded as a dated
exception and fixed in the next release whatever its severity.

## Supported versions

The latest minor version receives security fixes. Older versions should be
upgraded with `bastionos upgrade`.

## Scope

In scope: this repository (the control plane, the SSH, RDP/VNC and
database gateways, the web console, the installer, the Compose and Helm
deployments) and the official images built from it.

Out of scope: vulnerabilities of a dependency already public upstream
(report them upstream; tell us if BastionOS is exposed), findings needing a
host already compromised as root, missing hardening without a concrete
impact, and the third-party services an installation connects to.

The threat model is in [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md).
