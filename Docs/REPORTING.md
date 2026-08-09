# Reporting und Scores

## Vier Scores

### Threat Intelligence Score
Wie stark ist die externe/kuratierte Evidenz?
- exakter bekannter Vulnerable-/Blocked-Hash,
- Verified-Status,
- Microsoft Blocklist,
- exaktes BYOVD-Profil.

### Exposure Score
Wie erreichbar/interessant ist die lokale Angriffsfläche?
- System32-Treiber,
- Device Interface,
- breite Device ACL,
- IOCTL-Kandidaten,
- sensitive Kernel-Imports.

### Active Risk Score
Wie aktiv ist der Treiber?
- aktuell running,
- kürzlich geladen,
- kürzlich installiert,
- Schutzmaßnahmen werden mindernd berücksichtigt.

### Remediation Score
Gewichtete Priorität aus den drei Bereichen. Dient zur Reihenfolge der Bearbeitung, **nicht** zur Auswahl eines Exploits.

## Explainability

`WhyFlagged` enthält die einzelnen Score-Beiträge.

Beispiel:

```text
+70 known vulnerable/blocked intelligence match;
+15 source marked verified;
+20 present in System32 drivers;
-10 HVCI enabled;
-10 vulnerable-driver blocklist enabled
```

## Provenance

`driver-provenance.csv` korreliert Treiberdateien mit `Win32_PnPSignedDriver`:
- Device Name,
- Device Class,
- Provider,
- Manufacturer,
- INF,
- Device ID,
- aktuell gebunden ja/nein.

## Timeline

`driver-timeline.csv` normalisiert:
- Sysmon Driver Load Event 6,
- Code Integrity Events,
- Driver Service Installation Events.

## AV/EDR

Erkennung ist evidenzbasiert:
- SecurityCenter2,
- laufende Dienste,
- laufende Prozesse,
- installierte Anwendungen,
- Defender-spezifisch `Get-MpComputerStatus`.

Ein installierter Registry-Eintrag allein wird nicht automatisch als „Active“ gewertet.


## Exploit Intelligence 2.3 outputs

```text
exploit-intel.json
exploit-intel-inventory-leads.csv
exploit-intel-inventory-leads.json
sigma-rules\
```

`exploit-intel.json` enriches prioritized findings.

`exploit-intel-inventory-leads.csv` scans the full inventory for affected-driver filename mappings from the supplied research database. These are **research leads only**; the file explicitly states that affected version/build applicability is not established.

The main HTML report shows:

- Exploit-intel match count
- Public PoC/reference count
- ResearchMaturityScore
- maximum research CVSS
- inventory research leads
- number of generated Sigma rules
