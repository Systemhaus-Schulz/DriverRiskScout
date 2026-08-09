# Collector API

Basis: `https://<collector>/api/v1`

## Health

```http
GET /api/v1/health
```

Keine Authentisierung.

## Ingest

```http
POST /api/v1/ingest
X-DRS-API-Key: <ingest-secret>
Content-Type: application/json
```

Body Schema 2.0:

```json
{
  "schema_version": "2.0",
  "report": {
    "scan_id": "...",
    "created_at": "...",
    "tool": {},
    "host": {},
    "statistics": {},
    "protection": {},
    "app_control": {},
    "security_products": {},
    "findings": [],
    "changes": {}
  },
  "wazuh_events": [],
  "inventory": [],
  "provenance": []
}
```

Antwort:

```json
{
  "accepted": true,
  "host_id": "...",
  "snapshot_id": 123,
  "sha256": "..."
}
```

## Admin API

HTTP Basic Auth:

```text
GET /api/v1/hosts
GET /api/v1/hosts/{host_id}
GET /api/v1/snapshots/{snapshot_id}
```

## Speicherung

Raw Payload:
- SHA-256 über den empfangenen JSON-Body,
- gzip-komprimiert in SQLite,
- Findings/Changes zusätzlich normalisiert für Dashboard-Abfragen.


## Fleet Driver Search

```text
GET /api/v1/drivers?name=IOMap64.sys
GET /api/v1/drivers?sha256=<64-hex>
GET /api/v1/drivers?host_id=<id>
```

Das Dashboard bietet dieselbe Suche unter `/drivers`.


## Finding Investigation API

```text
GET /api/v1/findings/{finding_id}
GET /api/v1/findings/{finding_id}?refresh=true
```

Returns:

- normalized finding metadata,
- full evidence object sent by the Agent,
- optional cached/live GitHub and NVD enrichment.

HTML Investigation page:

```text
GET /finding/{finding_id}
GET /finding/{finding_id}?refresh=true
```

`refresh=true` bypasses the normal online-enrichment cache for that investigation.

The API never returns the configured GitHub/NVD API secrets.


## Exploit Intelligence fields

Finding JSON may include:

```text
ExploitIntelMatchCount
ExploitIntelMatches
ExploitIntelCves
ExploitIntelReferences
ExploitIntelTypes
ExploitIntelMaxCVSS
HasPublicPoCReference
ResearchMaturityScore
```

The latest report also includes:

```text
report.exploit_intel.inventory_leads
```

The Collector host HTML page renders those inventory leads from the latest stored snapshot.
