# Konfiguration

Datei: `Agent/config/config.json`

Die Beispielkonfiguration liegt in `config.example.json`.

## Scan

```json
"Scan": {
  "IncludeStopped": true,
  "DriverStore": true,
  "EventLogs": true,
  "LookbackDays": 30,
  "EnableNvdLookup": false,
  "EnableYara": false,
  "YaraExecutable": "",
  "EnableDeviceAclProbe": false,
  "MaxDeviceAclProbes": 25,
  "EnableOnlineCertificateRevocation": false
}
```

### Empfehlungen

Produktive Clients:
- `IncludeStopped=true`
- `DriverStore=true`
- `EventLogs=true`
- `EnableDeviceAclProbe=false`
- `EnableNvdLookup=false` wenn Internetzugriffe minimiert werden sollen
- YARA nur aktivieren, wenn `yara.exe` kontrolliert verteilt wird

Lab/Audit:
- Device ACL Probe optional
- Online Certificate Revocation optional
- NVD/YARA optional

## Collector

```json
"Collector": {
  "Enabled": true,
  "Url": "https://drs.example.local",
  "ApiKeyEnvironmentVariable": "DRS_COLLECTOR_API_KEY",
  "SkipCertificateCheck": false,
  "TimeoutSeconds": 30,
  "RetrySpoolBeforeScan": true
}
```

`SkipCertificateCheck=true` nur kurzfristig im Lab. Nicht als Dauerlösung verwenden.

## Full Inventory

```json
"IncludeFullInventoryInAgentPayload": true
```

Bei `true` erhält der Collector das vollständige `.sys`-Inventar plus Provenance. Bei sehr großen Flotten kann dies deaktiviert werden, wenn nur Findings/State benötigt werden.

## Exitcodes

- 0: erfolgreich, kein Medium/High/Critical
- 10: mindestens Medium
- 20: mindestens High
- 30: mindestens Critical
- 50: für partielle Scans reserviert
- 90: interner Fehler

Die Werte sind konfigurierbar.

## Wazuh

```json
"Wazuh": {
  "Enabled": true,
  "OutputPath": "C:\\ProgramData\\DriverRiskScout\\wazuh-driver-findings.ndjson"
}
```


## First-run Change Suppression

```json
"State": {
  "SuppressInitialChangeEvents": true
}
```

Bei `true` wird der erste Lauf als Baseline angelegt, ohne für jede bereits vorhandene Treiberdatei `driver_new` und für jedes aktive Security-Produkt `security_product_added` zu erzeugen. Ab dem zweiten Lauf werden Änderungen normal gemeldet.


## Identity / Site / Tags

```json
"Identity": {
  "Site": "Kunde-A-Dortmund",
  "Tags": ["workstation", "finance"]
}
```

Beim ersten Lauf wird eine persistente Agent-ID unter `C:\\ProgramData\\DriverRiskScout\\State\\agent-id.txt` erzeugt. Sie bleibt bei einer Hostnamenänderung gleich. `Site` und `Tags` werden zentral an den Collector übertragen und dienen der organisatorischen Zuordnung; sie sind keine Sicherheits-/Mandantentrennung.


## Investigation detail pages

Agent configuration:

```json
"Investigation": {
  "GenerateDetailPages": true,
  "IncludeGitHubSearchLinks": true,
  "IncludeSafeValidationCommands": true
}
```

`GenerateDetailPages=true` creates a static read-only evidence page for every prioritized driver finding.

Live GitHub/NVD API enrichment is a **Collector** feature and is configured through the Collector environment, not the endpoint Agent.


## Exploit Intelligence

```json
"Scan": {
  "EnableExploitIntel": true,
  "EnableExploitIntelOnline": false,
  "ExploitDbPath": "profiles\\exploit-db.json",
  "GenerateSigmaRules": true
}
```

`config.imported-v2.3.0.json` contains a migrated version of the supplied configuration. It preserves the supplied local report/state paths, scan toggles and compatible exit codes while retaining DriverRiskScout's environment-variable based Collector API-key handling.
