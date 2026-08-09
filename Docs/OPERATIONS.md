# Betrieb / Operations

## Täglicher Ablauf

Empfohlen: einmal pro Tag als SYSTEM. Zusätzlich kann nach größeren Treiber-/Firmware-/Security-Agent-Updates manuell gescannt werden.

## Was im SOC relevant ist

Hohe Priorität:
1. Known vulnerable + Running.
2. Exact Microsoft blocklist + Load-Telemetrie.
3. Protection regression (HVCI/Blocklist/Tamper Protection aus).
4. Security product removed/inactive.
5. Driver hash changed.
6. Neuer unbekannter Treiber + Device/IOCTL/Kernel-Heuristik.

Niedrigere Priorität:
- reine DriverStore-Leichen,
- alte, aber nicht als verwundbar bekannte Versionen,
- Filename-only Hinweise ohne Hashbestätigung.

## Baseline / First Seen

Beim ersten Lauf entstehen viele `driver_new`-Ereignisse. Das ist erwartbar. Für produktive Wazuh-Alarmierung kann der erste Lauf als Baseline betrachtet werden.

Ab Lauf 2 werden Veränderungen aussagekräftiger:
- `driver_new`
- `driver_removed`
- `driver_hash_changed`
- `driver_state_changed`
- `protection_changed`
- `security_product_added`
- `security_product_removed`

## Collector-Spool

Wenn Upload fehlschlägt:

```text
C:\ProgramData\DriverRiskScout\Spool\pending-*.json
```

Beim nächsten Agentlauf wird die Queue zuerst erneut übertragen.

## Log

Jeder Scanordner enthält:

```text
DriverRiskScout.log.jsonl
```

Format: JSON Lines, Felder `timestamp`, `level`, `message`, optional `data`.

## Ergebnisdateien

Wichtige Dateien:
- `DriverRiskScout-v2-report.html`
- `report-v2.json`
- `prioritized-findings-v2.csv`
- `driver-inventory.csv`
- `driver-provenance.csv`
- `driver-timeline.csv`
- `driver-changes.csv`
- `protection-changes.csv`
- `security-product-changes.csv`
- `wazuh-v2.ndjson`

## Performance

Der statische PE-Cache ist SHA-256-basiert und persistent. Dadurch werden unveränderte Binärdateien nicht erneut vollständig statisch geparst. Der SHA-256 wird weiterhin frisch validiert.

Die Hash-/Signatur-/PE-Voranalyse kann unter PowerShell 7 mit `Performance.MaxParallelism` parallel laufen. Standard ist 4. Korrelation, Risk-Scoring und Report-Erzeugung bleiben seriell/deterministisch. Bei einem Fehler in der Parallelphase fällt der Core automatisch auf serielle Analyse zurück.

Server/API können parallel Client-Uploads verarbeiten.
