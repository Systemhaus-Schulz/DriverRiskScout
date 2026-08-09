# Upgrade

## 1.x -> 2.0

2.0 verwendet neue Pfade und ein neues Report-Schema.

Empfohlen:
1. Alte Version sichern.
2. 2.0 parallel in Testordner entpacken.
3. `Test-DriverRiskScout.ps1`.
4. Einen lokalen Scan ausführen.
5. Collector testen.
6. Erst dann Scheduled Task installieren.

Die 1.1.5-Core-Logik ist im Unterordner `Agent/Core` als Ausgangsbasis enthalten und wird von 2.0 orchestriert.

## State übernehmen

Alte `baseline.json` kann als Referenz archiviert werden. 2.0 baut unter:

```text
C:\ProgramData\DriverRiskScout\State
```

eine neue persistente First-/Last-Seen-Historie auf.

## Server

Vor Upgrade:
- Docker Volume `driver-riskscout_drs_data` sichern.
- `docker compose down`
- Paket aktualisieren.
- `docker compose up -d --build`

Schemaänderungen innerhalb 2.x sollen migrationsfähig gehalten werden.
