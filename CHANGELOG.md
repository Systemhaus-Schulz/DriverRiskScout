# Changelog

## 3.1.0
- Added Driver Package Intelligence based on structured PnPUtil XML plus CIM/DISM metadata.
- Added package provenance: published INF, original INF, provider, class, version, DriverStore root, package files and bound PnP devices.
- Added INF metadata extraction including CatalogFile, Provider, Class, ClassGuid, DriverVer and hardware-ID indicators.
- Added catalog signature assessment and optional SignTool catalog-membership verification.
- Added package trust states: Verified, CatalogSignatureValidMembershipNotVerified, CatalogMissing, CatalogSignatureIssue and CatalogMembershipFailure.
- Added PnP device mapping and device-problem detection using Win32_PnPSignedDriver / Win32_PnPEntity.
- Added unused third-party driver-package detection from PnPUtil device counts.
- Added package hardware-exposure score, kept separate from vulnerability/exploitability scoring.
- Added Code Integrity Decision Analyzer for existing Code Integrity telemetry.
- Added deterministic package fingerprint using normalized package identity plus INF/CAT/package-file hashes.
- Added explicit Golden Package Baseline write/compare workflow and same-version/different-fingerprint drift detection.
- Added package trust graph linking package -> INF -> catalog -> files -> devices.
- Added package-level remediation guidance without automatic removal.
- Added Collector Fleet Package Drift page/API with cross-host fingerprint/version comparison.
- Added Wazuh rules 111080-111082 for package trust issues, PnP device problems and golden package-baseline drift.
- Added report-v3.1.json and DriverRiskScout-v3.1-report.html while retaining v3/v2 compatibility aliases.
- Retains all DriverRiskScout 3.0 intelligence, KEV, Microsoft blocklist, timeline, lineage, signer, remediation and fleet features.
- No driver/package removal, DriverStore modification, driver loading, IOCTL execution, PoC execution or security-policy mutation was added.

## 3.0.0
- Added unified Intelligence Update Engine with cached LOLDrivers, CISA KEV and Microsoft Vulnerable Driver Blocklist snapshots plus on-demand NVD metadata.
- Added source manifest with fetch time, SHA256, status, errors and cache reuse.
- Added Microsoft blocklist freshness/coverage analysis and local-vs-latest coverage-gap candidates.
- Added read-only policy simulation for latest Microsoft recommended block rules versus current scan coverage and local protection posture.
- Added live CISA KEV enrichment without folding KEV status into CVSS.
- Added live LOLDrivers exact installed-hash correlation.
- Expanded driver timeline with Sysmon Event ID 6, Code Integrity, driver-install and Service Control Manager telemetry.
- Added driver lineage analysis across DriverStore/System32 copies and versions, including retained historical vulnerable/blocked copies.
- Added local signer intelligence: peer-driver counts, vulnerable/blocked peer correlation, signature health and explainable local signer-risk score.
- Added remediation planner with urgency, action type, reboot likelihood, business-impact context, safe validation commands and supported remediation workflow.
- Added explainability evidence graph JSON and local/server evidence views.
- Added Collector Fleet Comparison page/API with latest per-host KEV, policy-gap, lineage, signer and protection posture.
- Added Collector Remediation Tracking page/API that marks host+driver-hash findings Open or Resolved based on each host's latest snapshot.
- Added Wazuh rules 111070-111073 for KEV findings, Microsoft blocklist coverage gaps, vulnerable lineage and elevated local signer correlation.
- Added report-v3.json, DriverRiskScout-v3-report.html and wazuh-v3.ndjson while retaining v2 filename aliases for compatibility.
- Retains CVE Applicability Engine and all 2.3.x/2.4.0 PowerShell 7.6 and zero-findings fixes.
- No driver loading, IOCTL execution, PoC execution or security-policy modification was added.

## 2.4.0
- Added CVE Applicability Engine with Confirmed / Affected / ResearchLead / NotAffected / StaleMapping states.
- Added Windows release/build identity including 24H2/26100, 25H2/26200 and 26H1/28000 mappings.
- Added curated applicability rules for CVE-2023-21768, CVE-2020-0796, CVE-2022-37969 and the stale tpm.sys mapping for CVE-2023-29360.
- Added read-only UBR/DisplayVersion collection for full OS build comparison.
- Added cve-applicability.csv and cve-applicability.json.
- HTML and Collector host pages now show applicability status, confidence, local OS/build, affected range, KEV flag and reason.
- NVD client now uses the current cveIds query parameter instead of deprecated cveId.
- Added Wazuh cve_applicability events and rules 111061/111062.
- Added offline regression tests for Windows 11 25H2 false-positive suppression, stale TPM mapping detection, scoped closed-release behavior and disabled-engine report safety.
- Retains all 2.3.6 clean-host and PowerShell 7.6 fixes.
- No exploit execution, driver loading or IOCTL activity added.

## 2.3.6
- Fixed the remaining zero-findings clean-host pipeline paths.
- RiskEngine, Exploitability, Investigation, LabValidation, ExploitIntel and Sigma now explicitly accept empty findings collections.
- Additional inventory/event array parameters were made empty-safe where a clean system can legitimately return no records.
- Main orchestration uses explicit zero-findings branches for exploitability, investigation records/pages, lab validation and Sigma.
- Added full zero-findings pipeline regression test across all affected modules.
- Startup now prints DriverRiskScout version and the exact entry-script path.
- Error output now reports the originating script, line, command and stack instead of only the global catch line.
- No vulnerability scoring or classification semantics changed.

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
