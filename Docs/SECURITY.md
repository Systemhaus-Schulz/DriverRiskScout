# Security Hardening

## Agent

- Agentdateien nur aus vertrauenswürdiger Quelle verteilen.
- `C:\Program Files\DriverRiskScout` nur für Administratoren/SYSTEM schreibbar lassen.
- API-Key nicht in `config.json` speichern.
- API-Key über Machine Environment Variable oder vorhandenes Secrets-/RMM-System setzen.
- Device ACL Probe standardmäßig deaktiviert lassen.
- Keine automatische Remediation/Löschung verwundbarer Treiber aktivieren: Hardware-/Boot-Ausfälle sind möglich.

## Collector

- Nie direkt unverschlüsselt ins LAN/Internet veröffentlichen.
- TLS-Reverse-Proxy verwenden.
- Ingest-Key und Admin-Passwort trennen.
- Lange zufällige Geheimnisse verwenden.
- Dashboard zusätzlich über VPN, IP-Allowlist oder SSO schützen.
- `server-data` mit restriktiven Dateirechten betreiben.
- Collector nicht mit Domain-Admin- oder Endpoint-Admin-Zugangsdaten ausstatten.
- Regelmäßige SQLite-Backups.
- Reverse-Proxy-/Container-/OS-Patches aktuell halten.

## Datenschutz

Standardmäßig können folgende Informationen zentral landen:
- Hostname/OS/Build,
- Treiberpfade,
- Hashes,
- Hersteller/Version,
- PnP-Geräteinformationen,
- AV/EDR-Produktnamen,
- Security-Posture,
- Event-Metadaten,
- vollständiges Driver-Inventar.

Vor Kundeneinsatz Auftrags-/Datenschutzanforderungen und Aufbewahrungszeit definieren.

## Keine Exploitability-Garantie

Ein `Known`-Hash bestätigt die Übereinstimmung mit einer Threat-Intelligence-Quelle. Er beweist nicht, dass ein Exploit auf genau diesem OS-/Policy-Kontext erfolgreich wäre.

`PolicyAssessment` ist eine Bewertung:
- `Observed loaded`
- `Observed loaded recently`
- `Code Integrity event observed`
- `Likely constrained by policy`
- `Policy protections present`
- `Unknown`

Nur echte Telemetrie wird als beobachteter Zustand bezeichnet.


## Online Investigation privacy and token scope

`DRS_ONLINE_ENRICHMENT=true` sends driver filenames, SHA-256 values and CVE identifiers to public GitHub/NVD APIs.

Set it to `false` where this egress is not acceptable.

Use a minimally privileged `DRS_GITHUB_TOKEN`; never reuse an administrative GitHub token. DriverRiskScout displays GitHub research metadata only and does not clone, compile or execute PoC code.


## Research database trust boundary

`Agent/profiles/exploit-db.json` is untrusted research input.

DriverRiskScout:

- parses it as data,
- does not import PowerShell/code from it,
- does not execute URLs,
- does not download referenced PoCs,
- does not promote filename-only matches into confirmed vulnerability findings,
- preserves the source's `Verified` flag only as source metadata.

Exact hash evidence and primary vendor/platform evidence remain stronger signals.
