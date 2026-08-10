# Changelog

## 2.3.5
- Fixed clean-host scans with zero prioritized findings.
- Exploit Intelligence now accepts an empty findings collection and returns zero results instead of terminating the scan.
- Full-inventory research-lead correlation still runs when prioritized findings are empty.
- Sigma generation now accepts an empty findings collection and returns zero generated rules.
- Empty investigations/research-lead JSON outputs are serialized as valid JSON arrays (`[]`).
- Added native zero-findings/zero-inventory/zero-Sigma regression tests.
- No vulnerability scoring or classification semantics changed.

## 2.3.4
- Fixed collision with PowerShell's automatic `$Matches` regex variable.
- Renamed the Exploit Intel local `$matches` collection to `$intelRecords`.
- Renamed Get-DRSResearchMaturityScore parameter from `$Matches` to `$ResearchRecords`.
- Prevents regex `-match` operations from replacing the exploit-intel collection with a Hashtable.
- Added native regression test that deliberately creates automatic `$Matches` and verifies research data remains intact.
- Added stack/location diagnostics to Exploit Intelligence smoke-test failures.
- No scoring or vulnerability-classification semantics changed.

## 2.3.3
- Fixed ExploitIntel lookup for JSON records produced by ConvertFrom-Json -AsHashtable.
- Get-DRSExploitProperty now supports IDictionary / OrderedHashtable input.
- Dictionary keys are resolved case-sensitively first to preserve case-colliding JSON keys.
- Added an ambiguity-safe case-insensitive fallback only when exactly one key matches.
- Added native regression tests for raw exploit-db CVE/AffectedDrivers lookup and afd.sys -> CVE-2023-21768 import mapping.
- No exploitability scoring or classification semantics changed.

## 2.3.2
- Fixed StrictMode property access in ExploitIntel.psm1.
- All optional research-record fields now use a safe property accessor.
- Missing CVE/URL/Type/CVSS/Verified fields can no longer abort Exploit Intelligence.
- Strengthened native self-test diagnostics for returned exploit-intel objects.
- No scoring or vulnerability classification semantics changed.

## 2.3.1
- Fixed PowerShell 7.6.x `Argument types do not match` in ExploitIntel.psm1.
- Replaced `New-Object System.Collections.Generic.List[...]` with direct .NET constructors.
- Removed direct `@($matches)` / `@($nvdRecords)` array-subexpression use on generic lists.
- Uses `.ToArray()` for Exploit Intel result materialization.
- Added a native PowerShell generic-list regression smoke test.
- No scoring, exploitability or research-mapping semantics changed.

## 2.3.0
- Integrated the supplied 15-record exploit-db.json as bundled research evidence.
- Added ExploitIntel.psm1 with filename/CVE correlation and optional NVD enrichment.
- Added separate ResearchMaturityScore; public PoC availability does not directly change endpoint exploitability.
- Added direct research/CVE/GitHub links to local and central Investigation pages.
- Added optional Metasploit-framework GitHub code-reference search on the Collector.
- Added Sigma.psm1 for experimental Sysmon Event ID 6 driver-load rules.
- Added exploit-intel fields to Wazuh finding events and rule 111029.
- Added migrated config.imported-v2.3.0.json while retaining environment-variable based Collector secrets.
- Corrected the supplied 2.3 script's Exploit Intel result-collection design by using a modular returned result stream.
- No PoC execution, driver loading, IOCTL exploitation or security-product tampering was added.

## 2.2.3
- Fixed PowerShell 7.6 single-element pipeline unrolling in the JSON case-collision self-test.
- The fixture is now explicitly wrapped in @() and validates count, type, and both case-distinct key pairs.
- No scanner or detection logic changed in this hotfix.

## 2.2.2
- Fixed Investigation.psm1 format-string failure while generating the read-only Win32_SystemDriver validation command.
- Escaped literal PowerShell scriptblock braces in the generated Where-Object command.
- Start-DriverRiskScout.cmd now runs Test-DriverRiskScout.ps1 before every scan.
- Strengthened the Investigation smoke test to validate the generated CIM command.

## 2.2.1
- Added non-invasive Lab Validation Mode.
- Correlates Code Integrity, driver/service installation and Sysmon driver-load telemetry.
- Adds LabValidationReadinessScore and block-evidence fields.
- Adds Wazuh lab-validation observation event/rule 111060.
- Explicitly keeps active driver loading, IOCTL execution and PoC execution out of DriverRiskScout.

## 2.2.0
- Added Vulnerability Investigation Console for each prioritized driver.
- Added clickable local and central driver detail pages.
- Added match-evidence chain and source confidence.
- Added LOLDrivers, CVE.org, NVD, CISA KEV, Microsoft, vendor and GitHub source links.
- Added optional live GitHub repository/issue/code/advisory enrichment with caching.
- Added optional NVD CVE/CVSS/CWE and CISA KEV enrichment.
- Added safe hash/signature/CIM/sc.exe query/qc validation commands.
- No sc create/start, IOCTL calls, PoC execution or driver-loading steps are generated.
- Fixed dynamic version heading, App Control presentation and active AV/EDR presentation.

## 2.1.0
- Added detection-only Exploitability Engine.
- Added CurrentExploitabilityScore/Level (0-100).
- Added PotentialIfLoadedScore/Level.
- Added Vulnerability Confidence.
- Added Reachability and low-privilege-access assessment.
- Added Primitive evidence/source and Privilege Impact.
- Added PrivilegeEscalationScore and evidence-based assessment.
- Added configurable exploitability-policy.json.
- Added exploitability-assessment.csv.
- Added HTML/Collector/Wazuh exploitability fields.
- Added Wazuh rules 111026 and 111027.
- Preserves read-only behavior: no exploit execution, no IOCTL attack, no driver loading, no AV/EDR tampering.

## 2.0.0 — 2026-08-09

Major architecture release.

### Agent
- Retains the 1.1.5 read-only driver core and threat-intelligence correlation.
- AV/EDR inventory from SecurityCenter2, services, processes, installed applications, Defender status and driver fingerprints.
- CiTool/App Control policy inventory with fallback to active CIP files.
- PnP/INF/device provenance.
- Explainable Threat Intelligence, Exposure, Active Risk and Remediation scores.
- Persistent Agent ID, Site and Tags.
- First Seen / Last Seen history and driver change detection.
- Protection regression and security-product change detection.
- Driver event timeline.
- SHA-256-addressed persistent PE-analysis cache.
- Bounded PowerShell 7 parallel static pre-analysis with serial fallback.
- Structured JSONL logging and stable exit codes.
- Local HTML/JSON/CSV/Wazuh output.
- Offline collector spool and retry.
- Scheduled-task installer/uninstaller.

### Collector
- FastAPI + SQLite/WAL collector.
- API-key authenticated ingest.
- Idempotent uploads by Agent ID + Scan ID.
- Gzip-compressed raw snapshots plus normalized findings/changes/inventory.
- Central dashboard and per-host history.
- Fleet driver search by file name or SHA-256.
- Retention controls.
- Central Wazuh NDJSON output.
- Docker deployment with non-root user, dropped capabilities and health check.

### Wazuh
- v2 JSON rules for findings, loaded known-vulnerable drivers, driver hash changes, protection regression and security-product disappearance.

### Safety
- No exploit execution, IOCTL exploitation, EDR/AV termination, PPL manipulation, driver loading/unloading or security-control modification.
