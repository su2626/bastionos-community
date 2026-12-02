# Audit export: dashboards and index templates

Samples for the destinations of the audit export
([AUDIT-EXPORT](../../../docs/integrations/AUDIT-EXPORT.md), ADR-0050). They are
checked by `internal/auditexport/templates_test.go`: every envelope field is
mapped, and, against real servers, the templates accept and deduplicate the
events and every dashboard panel returns data.

## Elasticsearch

```sh
curl -X PUT "$ES/_ilm/policy/bastionos-audit" -H 'Content-Type: application/json' \
  -d @elasticsearch/ilm-policy.json
curl -X PUT "$ES/_index_template/bastionos-audit" -H 'Content-Type: application/json' \
  -d @elasticsearch/index-template.json
```

BastionOS writes each event to the index of its month, chosen by the event's
time: `bastionos-audit-2026.11` with the default index name (a destination's
**Index** is the prefix). A batch sent again after a lost acknowledgement then
lands in the same index, where the event ID refuses the copy: a data stream or
a rollover alias would write the copy into its newer backing index, so neither
is used. The template applies to `bastionos-audit-*`; the policy deletes an
index 432 days after it was created, so that the last events of a month are
kept 400 days, the default retention of BastionOS itself. The policy must exist
before the first event arrives. With another index prefix, change the
template's `index_patterns`.

## OpenSearch

```sh
curl -X PUT "$OS/_plugins/_ism/policies/bastionos-audit" -H 'Content-Type: application/json' \
  -d @opensearch/ism-policy.json
curl -X PUT "$OS/_index_template/bastionos-audit" -H 'Content-Type: application/json' \
  -d @opensearch/index-template.json
```

Same indices and lifecycle; the policy's `ism_template` attaches it to each new
`bastionos-audit-*` index.

## Mapping

`dynamic: false`: a field added by a later schema is kept in `_source` but not
indexed until the template is updated, and is never refused. Identifiers,
schema, outcome and actor are `keyword`; `actor.display` has a `.text`
sub-field for full-text search; `target` and `data` are `flattened`
(`flat_object` on OpenSearch), so `data.reason:invalid_password` works without
mapping each schema. `chain.prev_hash` is stored, not indexed.

## Grafana

Import from **Dashboards > New > Import**, then pick the data source:

- `grafana/bastionos-audit-loki.json`: a Loki data source. Lines carry the
  labels `service_name=bastionos`, `source=audit`, `org_id`, `category` and
  `outcome`.
- `grafana/bastionos-audit-elasticsearch.json`: an Elasticsearch data source
  on the index pattern `bastionos-audit-*`, time field `@timestamp`. It works with
  OpenSearch through Grafana's Elasticsearch data source; with the OpenSearch
  plugin, the Lucene queries are the same.

Both show events and failures by category, failed sign-ins and the accounts
behind them, the most active administrators, administrative changes, panic
mode and retention events, and the raw events, filtered by organization.
