# ADR-0001: Record architecture decisions

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
The charter requires every significant technical change to be justified in an
ADR before it is applied, so that every contributor works from the same
recorded decisions.

## Decision
Use lightweight ADRs in `docs/adr/`, numbered, using
[0000-template.md](0000-template.md). A pull request that introduces a major
dependency, a new component, a protocol or a change to a security boundary
must reference an ADR. Premium and control-center repositories keep their own
`docs/adr/` for decisions local to them and link to core ADRs for shared
contracts.

## Alternatives considered
- Wiki pages: not versioned with the code, not reviewable in pull requests.
- No formal record: decisions get lost and are argued again.

## Consequences
Small overhead per decision; traceability for audits (ISO 27001 / SOC 2
evidence of change management).
