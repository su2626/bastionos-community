# Definition of Done

A backlog item is **done** only when every applicable line is true. The pull
request description states which lines apply and how each one was verified.

## Specification
- [ ] The specification exists in `docs/` and has acceptance criteria.
- [ ] Dependencies on other items and ADRs are identified.
- [ ] Security risks are listed and the threat model is updated if a trust
      boundary, asset or component changed.
- [ ] The edition (Community / Premium) is stated and respects the core
      boundary ([ADR-0012](../adr/0012-premium-boundary.md)).

## Implementation
- [ ] Code follows the module boundaries ([ADR-0002](../adr/0002-modular-control-plane.md)).
- [ ] Inputs validated; no string-built SQL, LDAP filters or shell commands.
- [ ] Sensitive operations emit audit events with the versioned schema.
- [ ] No secret, token or credential in code, logs, events, images or charts.
- [ ] Errors fail closed for authorization and secret retrieval.
- [ ] Any new third-party dependency has a recorded licence and justification
      ([THIRD-PARTY-LICENSES](../legal/THIRD-PARTY-LICENSES.md)); major ones
      have an ADR.
- [ ] No code copied from JumpServer or other incompatible sources.

## Tests
- [ ] Unit tests and, where relevant, integration tests cover every acceptance
      criterion, including negative and security cases.
- [ ] Cross-organization isolation tested for new API resources.
- [ ] License boundary tested when the feature is premium or touches licensing.
- [ ] CI is green; results are reported as executed.

## Deployment
- [ ] Works with Docker Compose and Helm with the same image and config keys.
- [ ] Health/readiness reflect the new dependencies.
- [ ] HA behaviour (replicas, drain, failure of a dependency) is described and,
      from P2, tested.
- [ ] Containers remain non-root, read-only, without added capabilities.

## Documentation
- [ ] `docs/STATUS.md` updated.
- [ ] User/admin documentation and limitations updated (no overclaiming).
- [ ] ADRs added or updated for significant decisions.
- [ ] Changelog entry.

## Review
- [ ] One pull request per independent feature.
- [ ] Reviewed and approved by a maintainer; security review for changes to
      authentication, authorization, secrets, gateways, crypto or licensing.
