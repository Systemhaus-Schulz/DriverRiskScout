# Wazuh Integration

DriverRiskScout schreibt JSON Lines und benötigt keinen eigenen Decoder, solange Wazuh den eingebauten JSON-Decoder verwendet.

## Variante A – jeder Windows-Agent sendet direkt an Wazuh

Auf dem Windows-Agent den Inhalt von `agent-localfile.xml` in `<ossec_config>` einfügen.

Quelle:

```text
C:\ProgramData\DriverRiskScout\wazuh-driver-findings.ndjson
```

Danach Wazuh-Agent neu starten.

## Variante B – zentraler DriverRiskScout Collector

Der Collector schreibt:

```text
/data/wazuh/driver-risk-scout.ndjson
```

Liegt der Wazuh Manager auf demselben Host, kann diese Datei mit `collector-localfile.xml` überwacht werden.

Bei getrennten Hosts die Datei über eine geeignete, authentisierte Log-Pipeline an Wazuh übertragen.

## Manager Rules

Kopieren:

```text
111_driver_risk_scout_v2_rules.xml
```

nach:

```text
/var/ossec/etc/rules/
```

Wazuh Manager neu starten.

## Regeln testen

```bash
/var/ossec/bin/wazuh-logtest
```

Eine Zeile aus `sample-events.ndjson` einfügen.

## Relevante Rule IDs

- 111010 Scan Summary
- 111020 Medium
- 111021 High
- 111022 Critical
- 111023 Known + Running
- 111024 Microsoft Blocklist Exact
- 111030 New Driver
- 111031 Driver Hash Changed
- 111040 Protection Changed
- 111041 Critical Protection Regression
- 111050 Security Product Added
- 111051 Security Product Removed

## Hinweis zum ersten Lauf

Der erste First-Seen-Lauf erzeugt erwartungsgemäß viele `driver_new`-Events. Vor produktiver Alerting-Eskalation sollte eine Baseline erstellt werden.


## Exploitability Rules (2.1)

- 111026: Current Exploitability Level High/Critical
- 111027: privilege-escalation-relevanter Primitive aus Threat Intelligence

Neue Felder:
- driver_risk_scout.exploitability_score
- driver_risk_scout.exploitability_level
- driver_risk_scout.potential_if_loaded_score
- driver_risk_scout.privilege_escalation_score
- driver_risk_scout.privilege_escalation_assessment
- driver_risk_scout.reachability
- driver_risk_scout.primitive

## Exploit Intelligence 2.3

- `111029`: a public exploit/research reference exists for a finding.

This is intentionally a moderate research signal and does not mean the endpoint is exploitable.
