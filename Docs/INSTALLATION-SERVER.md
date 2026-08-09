# Installation – zentraler Collector

## Empfohlene Variante: Docker

```bash
cp .env.example .env
```

Zwei verschiedene, lange Zufallswerte setzen:

```env
DRS_INGEST_API_KEY=...
DRS_ADMIN_USER=admin
DRS_ADMIN_PASSWORD=...
```

Danach:

```bash
docker compose up -d --build
docker compose logs -f
```

Health Check:

```bash
curl http://127.0.0.1:8088/api/v1/health
```

## Warum Port 8088 nur localhost?

`docker-compose.yml` veröffentlicht:

```text
127.0.0.1:8088:8088
```

Damit wird der Collector nicht versehentlich unverschlüsselt im LAN veröffentlicht. Für Clients muss ein TLS-Reverse-Proxy davor stehen.

Beispiel-Ziel:

```text
https://drs.example.local
        |
        v
Reverse Proxy TLS
        |
        v
127.0.0.1:8088
```

## Reverse Proxy

Jeder übliche HTTPS-Reverse-Proxy ist geeignet. Anforderungen:

- TLS 1.2/1.3,
- Body-Größe mindestens `DRS_MAX_PAYLOAD_BYTES`,
- Forwarding an `http://127.0.0.1:8088`,
- optional zusätzliche IP-Allowlist / SSO / MFA für das Dashboard,
- `/api/v1/ingest` muss den Header `X-DRS-API-Key` unverändert weiterreichen.

## Daten sichern

Persistente Daten liegen im Docker Named Volume:

```text
driver-riskscout_drs_data
```

Enthalten sind SQLite-Datenbank und zentrale Wazuh-NDJSON-Datei. Für ein konsistentes Backup den Collector kurz stoppen oder ein SQLite-kompatibles Backup-Verfahren nutzen.

Beispiel für ein Dateibackup bei gestopptem Collector:

```bash
docker compose stop driver-riskscout-collector
docker run --rm \
  -v driver-riskscout_drs_data:/data:ro \
  -v "$PWD":/backup \
  alpine sh -c 'cd /data && tar czf /backup/driver-riskscout-data.tgz .'
docker compose start driver-riskscout-collector
```

## Retention

```env
DRS_RETENTION_DAYS=90
```

Alte Snapshots werden bei neuen Ingests bereinigt. Host-Objekte bleiben bestehen.

## Dashboard

Browser:

```text
https://drs.example.local/
```

Authentisierung: HTTP Basic mit `DRS_ADMIN_USER` / `DRS_ADMIN_PASSWORD` oder zusätzliche Authentisierung am Reverse Proxy.

## API- und Dashboard-Geheimnisse trennen

`DRS_INGEST_API_KEY` darf **nicht** identisch mit dem Dashboard-Passwort sein.


## Investigation Console – GitHub/NVD

```env
DRS_ONLINE_ENRICHMENT=true
DRS_ENRICHMENT_TTL_HOURS=12
DRS_ONLINE_TIMEOUT_SECONDS=8
DRS_GITHUB_TOKEN=
DRS_NVD_API_KEY=
```

Without a GitHub token, public repository/issue/advisory queries may still work but are more rate limited. DriverRiskScout skips exact GitHub code search when no token is configured.

Enrichment results are cached in SQLite.
