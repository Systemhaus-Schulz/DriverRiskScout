# Architektur

## Zielbild

```text
┌──────────────────────── Windows Endpoint ─────────────────────────┐
│ DriverRiskScout Agent                                             │
│                                                                   │
│ Core Driver Scan ─┐                                               │
│ AV/EDR Inventory ─┤                                               │
│ App Control/CiTool├─> Risk/Change Engine -> Local Reports         │
│ PnP Provenance ───┤                    │                          │
│ Event Timeline ───┘                    ├─> Wazuh NDJSON           │
│                                       └─> HTTPS Collector Upload  │
│                                              │                    │
│                   Offline failure -> Spool <-┘                    │
└───────────────────────────────────────────────────────────────────┘
                                               │
                                               v
┌──────────────────── DriverRiskScout Collector ────────────────────┐
│ FastAPI API                                                      │
│  POST /api/v1/ingest  (X-DRS-API-Key)                            │
│  Read-only Dashboard (HTTP Basic / reverse proxy)                │
│                                                                  │
│ SQLite WAL                                                       │
│  Hosts | Snapshots | Findings | Changes                          │
│                                                                  │
│ Central Wazuh NDJSON -> optional Wazuh Manager                   │
└──────────────────────────────────────────────────────────────────┘
```

## Trust Model

Der Collector erhält **keine administrativen Zugangsdaten** für Endpoints und startet keine Remote-Prozesse. Endpoints führen den Scanner lokal aus und senden ausschließlich Messergebnisse an den Collector.

Vorteile:
- kein Domain-Admin-/Local-Admin-Schlüssel auf dem Collector,
- kein Remote-Service-Control- oder WinRM-Zwang,
- Firewall-Regel nur Client -> Collector notwendig,
- Agent funktioniert bei Collector-Ausfall weiter,
- fehlgeschlagene Uploads werden lokal gespult.

## Agent-Pipeline

1. Konfiguration laden.
2. Pending-Spool erneut senden.
3. Driver-Core starten.
4. LOLDrivers / Microsoft Blocklist / BYOVD Profiles korrelieren.
5. AV/EDR inventarisieren.
6. CiTool/App Control inventarisieren.
7. PnP/INF-Provenance korrelieren.
8. Timeline normalisieren.
9. Explainable Risk berechnen.
10. First/Last Seen und Regressionen bestimmen.
11. HTML/JSON/CSV/Wazuh erzeugen.
12. Optional vollständiges Inventar an Collector senden.
13. Exitcode nach höchster Priorität setzen.

## Datenspeicher

Endpoint:
- Reports: `C:\ProgramData\DriverRiskScout\Reports`
- State: `C:\ProgramData\DriverRiskScout\State`
- PE cache: `C:\ProgramData\DriverRiskScout\Cache`
- Offline spool: `C:\ProgramData\DriverRiskScout\Spool`
- Wazuh: `C:\ProgramData\DriverRiskScout\wazuh-driver-findings.ndjson`

Collector:
- SQLite: `/data/drs.sqlite3`
- Wazuh: `/data/wazuh/driver-risk-scout.ndjson`

## Cache-Sicherheitsmodell

Der PE-Cache wird **nach einem frisch berechneten SHA-256** adressiert. DriverRiskScout vertraut nicht nur auf `LastWriteTime` oder Dateigröße, weil ein Angreifer Zeitstempel manipulieren kann. Somit kann eine geänderte Datei den statischen Analysecache nicht allein durch gleichbleibende Metadaten wiederverwenden.

## Skalierung

SQLite + WAL ist für kleine/mittlere interne Installationen und typische tägliche Agent-Scans geeignet. Für große Flotten sollte der Collector später auf PostgreSQL, einen Queue-Layer und mehrere API-Worker erweitert werden. Das Agent-Protokoll (`/api/v1/ingest`, Schema 2.0) bleibt dabei stabil.
