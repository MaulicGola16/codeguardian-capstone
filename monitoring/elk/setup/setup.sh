#!/bin/sh
# One-shot ELK setup (the elk-setup container): retention policy, index template, then the
# Kibana data view, saved searches and dashboard (kibana-objects.ndjson). Safe to re-run.
set -eu
ES=http://elasticsearch:9200
echo "elk-setup: retention policy (delete after 30 days, section 7.12)"
curl -fsS -X PUT "$ES/_ilm/policy/codeguardian-logs" -H 'Content-Type: application/json' \
  -d '{"policy":{"phases":{"hot":{"actions":{}},"delete":{"min_age":"30d","actions":{"delete":{}}}}}}' >/dev/null
echo "elk-setup: index template codeguardian-logs-*"
curl -fsS -X PUT "$ES/_index_template/codeguardian-logs" -H 'Content-Type: application/json' \
  --data-binary @/setup/index-template.json >/dev/null
echo "elk-setup: Kibana objects (trace links to $GRAFANA_PUBLIC_URL)"
sed "s|__GRAFANA_URL__|${GRAFANA_PUBLIC_URL%/}|g" /setup/kibana-objects.ndjson > /tmp/objects.ndjson
curl -fsS -X POST "$KIBANA_URL/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
  -F file=@/tmp/objects.ndjson | grep -o '"success":[a-z]*'
echo "elk-setup: done"
