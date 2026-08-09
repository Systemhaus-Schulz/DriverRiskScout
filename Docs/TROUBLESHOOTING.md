# Troubleshooting

## `pwsh.exe` nicht gefunden

DriverRiskScout 2.0 benötigt PowerShell 7.x.

```powershell
$PSVersionTable.PSVersion
```

## Parser-Test

```powershell
.\Test-DriverRiskScout.ps1
```

Dieser Test prüft Hauptskripte, Module und JSON-Dateien mit dem echten PowerShell-Parser.

## LOLDrivers JSON `init/INIT`

Der Core verwendet unter PowerShell 7 `ConvertFrom-Json -AsHashtable`, damit case-distinct JSON-Keys unterstützt werden.

## Collector Upload schlägt fehl

Prüfen:

```powershell
$env:DRS_COLLECTOR_API_KEY
Invoke-RestMethod https://drs.example.local/api/v1/health
```

Spool:

```text
C:\ProgramData\DriverRiskScout\Spool
```

## TLS-Fehler

Zertifikatskette/DNS korrigieren. `SkipCertificateCheck=true` nur zur kurzfristigen Diagnose.

## Keine SecurityCenter2-Daten

Auf Windows Server ist `root\SecurityCenter2` häufig nicht wie auf Windows-Clients verfügbar. DriverRiskScout nutzt deshalb zusätzlich Dienste, Prozesse, Softwareinventar und Defender-Cmdlets.

## CiTool nicht verfügbar

CiTool steht nicht auf allen älteren Windows-Versionen zur Verfügung. DriverRiskScout fällt auf aktive `.cip`-Dateien zurück; deren Policy-Eigenschaften sind dann teilweise `Unknown`.

## Wazuh empfängt nichts

Agent:

```powershell
Get-Content C:\ProgramData\DriverRiskScout\wazuh-driver-findings.ndjson
```

Wazuh-Agent-Konfiguration und Dienst prüfen.

Manager:

```bash
/var/ossec/bin/wazuh-logtest
```

## Exitcode 10 trotz erfolgreichem Scan

Exitcode 10 bedeutet: Scan erfolgreich, mindestens ein Medium-Finding. Das ist kein Programmfehler.
