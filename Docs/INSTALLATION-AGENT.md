# Installation – Windows Agent

## Voraussetzungen

- Windows 10/11 oder unterstütztes Windows Server.
- PowerShell 7.x (`pwsh.exe`).
- Administratorrechte empfohlen; für vollständige Treiber-/Security-Abfragen und die Scheduled-Task-Installation erforderlich.
- HTTPS-Verbindung zum Collector, falls Agent-Modus genutzt wird.

## Manuell

```powershell
cd C:\Tools\DriverRiskScout-2.0.0\Agent
Copy-Item .\config\config.example.json .\config\config.json
.\Test-DriverRiskScout.ps1
.\DriverRiskScout.ps1 -ConfigPath .\config\config.json -Mode Local
```

## Dauerinstallation

Erhöhte PowerShell 7:

```powershell
.\Install-Agent.ps1 `
  -CollectorUrl 'https://drs.example.local' `
  -ApiKey '<random-api-key>' `
  -ScheduleTime '03:15'
```

Standard:
- Programmdateien: `C:\Program Files\DriverRiskScout`
- Daten: `C:\ProgramData\DriverRiskScout`
- Scheduled Task: `DriverRiskScout Daily`
- Task läuft als `SYSTEM`.

Das API-Key-Geheimnis wird bei Verwendung von `-ApiKey` als Machine Environment Variable `DRS_COLLECTOR_API_KEY` gespeichert. Alternativ kann es über RMM/GPO/Secrets-Management gesetzt werden.

## Ohne zentralen Server

```powershell
.\Install-Agent.ps1 -NoScheduledTask
```

und in `config.json`:

```json
{
  "Mode": "Local",
  "Collector": { "Enabled": false }
}
```

## Deinstallation

Programm entfernen, lokale Scan-Historie behalten:

```powershell
.\Uninstall-Agent.ps1
```

Alles einschließlich ProgramData und API-Key entfernen:

```powershell
.\Uninstall-Agent.ps1 -RemoveData -RemoveApiKey
```

## Device ACL Probe

Standardmäßig AUS:

```json
"EnableDeviceAclProbe": false
```

Nur kontrolliert in Test-/Audit-Umgebungen aktivieren. Der Probe öffnet einen `READ_CONTROL`-Handle, sendet aber keinen IOCTL.
