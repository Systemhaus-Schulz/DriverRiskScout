# Server-/Client-Betrieb

## Grundprinzip

Der Windows-PC ist der **Agent/Client**. Er führt den Scan lokal aus.

Der **Collector/Server**:
- startet keine Scans remote,
- besitzt keine Admin-Credentials der Clients,
- sammelt Ergebnisse,
- speichert Historie,
- bietet Dashboard/API,
- ermöglicht Fleet Driver Search,
- kann zentrale Wazuh-Events erzeugen.

## Kommunikationsrichtung

Nur:

```text
Client -> HTTPS -> Collector
```

Standard-Endpunkt:

```text
POST /api/v1/ingest
```

Header:

```text
X-DRS-API-Key
```

## Firewall

Clients benötigen TCP/443 zum Reverse Proxy des Collectors.

Der Collector selbst lauscht im Docker-Setup nur auf:

```text
127.0.0.1:8088
```

Der Reverse Proxy übernimmt TLS.

## Offline-Fähigkeit

Wenn ein Notebook/Client den Collector nicht erreicht:

```text
C:\ProgramData\DriverRiskScout\Spool\pending-*.json
```

Der nächste Lauf sendet diese Queue zuerst.

## Fleet Driver Search

Dashboard:

```text
https://drs.example.local/drivers
```

Suche nach:
- `IOMap64.sys`
- vollständigem SHA-256

API:

```text
GET /api/v1/drivers?name=IOMap64.sys
GET /api/v1/drivers?sha256=<hash>
```

Damit lässt sich z. B. nach einem neuen LOLDrivers-Hash zentral prüfen, welche Endpoints betroffen sind.

## Empfohlene Rollen

### Kleine Umgebung
- 1 Linux-/Docker-Host als Collector
- täglicher Agenttask auf Windows
- SQLite
- optional Wazuh auf demselben Host

### Größere Umgebung
- TLS Reverse Proxy
- Collector hinter interner Load-Balancing-/Proxy-Schicht
- später PostgreSQL statt SQLite
- Wazuh/SIEM separat
- API-Key-Rotation über RMM/Secrets Management

## Key Rotation

1. Neuen Ingest-Key auf Collector konfigurieren.
2. Neuen Key auf Clients verteilen.
3. Collector neu starten.
4. Test-Scan.
5. Alten Key verwerfen.

Die aktuelle v2-Implementierung verwendet einen aktiven Ingest-Key. Für überlappende Rotation kann später Multi-Key-Unterstützung ergänzt werden.

## Datenmenge

`IncludeFullInventoryInAgentPayload=true` überträgt das komplette Driver-Inventar und ermöglicht die Fleet Driver Search.

Wenn Bandbreite/Speicher wichtiger ist:

```json
"IncludeFullInventoryInAgentPayload": false
```

Findings, Protection und Security-Product-State werden weiterhin übertragen; die zentrale Vollinventarsuche ist dann für diesen Snapshot nicht verfügbar.
