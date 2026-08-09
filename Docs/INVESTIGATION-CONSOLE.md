# Vulnerability Investigation Console

DriverRiskScout 2.2 adds a dedicated investigation page for every prioritized driver finding.

## Purpose

The console answers five separate questions:

1. **What exactly matched?** Exact SHA-256, version hint, curated profile or heuristic?
2. **What does the endpoint show locally?** Running state, service, device reachability, policy protections and scores.
3. **What do independent sources say?** LOLDrivers, vendor advisories, Microsoft, CVE/NVD, CISA KEV and GitHub.
4. **Can the known attack path be relevant on this endpoint?** Current vs potential-if-loaded exposure and PrivEsc evidence.
5. **How can an administrator validate it safely?** Read-only commands only.

## Local report

In `DriverRiskScout-v2-report.html`, click the driver name. Detail pages are created below:

```text
<scan folder>\investigations\
```

Each page contains local file/hash/signature/vendor/version evidence, exact match confidence, exploitability/PrivEsc scores, reachability, source links, safe validation commands and remediation.

## Central Collector

On the host page, click a driver name. The central route is:

```text
/finding/<finding_id>
```

The central page can add optional live GitHub and NVD enrichment.

## GitHub integration

DriverRiskScout searches public GitHub research signals using:

- driver filename,
- exact SHA-256,
- associated CVE IDs.

It can display:

- repository search results,
- issue / pull-request search results,
- exact code-search results when `DRS_GITHUB_TOKEN` is configured,
- GitHub Advisory Database records for CVEs.

GitHub results are **secondary evidence**. A repository or PoC mention does not prove that the current endpoint is exploitable. DriverRiskScout does not clone repositories, compile PoCs or execute repository code.

### Configuration

Collector `.env`:

```env
DRS_ONLINE_ENRICHMENT=true
DRS_ENRICHMENT_TTL_HOURS=12
DRS_ONLINE_TIMEOUT_SECONDS=8

# Optional but recommended:
DRS_GITHUB_TOKEN=

# Optional:
DRS_NVD_API_KEY=
```

Use the lowest practical GitHub permissions. Do not use a high-privilege administrative token merely for public research.

## NVD and CISA KEV

For associated CVEs the Collector queries the NVD CVE API and can display:

- CVSS,
- CWE,
- vulnerability description,
- publication/modification dates,
- CISA KEV status,
- KEV due date and required action where available.

CISA KEV is a strong prioritization signal for exploitation in the wild, but does not prove exploitation on the scanned endpoint.

## Evidence priority

Recommended interpretation:

1. Exact local SHA-256.
2. Primary vendor advisory / CVE record.
3. Microsoft blocklist or platform policy.
4. NVD/CISA enrichment.
5. LOLDrivers driver-specific intelligence.
6. GitHub research/advisory results.
7. Filename/version hints.
8. Static heuristics.

Absence from one source is never silently converted into a "safe" verdict.

## Safe validation commands

Generated commands include only read-only checks, for example:

```powershell
Test-Path -LiteralPath 'C:\Windows\System32\drivers\example.sys'
Get-FileHash -LiteralPath 'C:\Windows\System32\drivers\example.sys' -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath 'C:\Windows\System32\drivers\example.sys' | Format-List *
Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -match 'example.sys' }
sc.exe query "ActualDiscoveredServiceName"
sc.exe qc "ActualDiscoveredServiceName"
```

The console intentionally does **not** generate:

- `sc.exe create`
- `sc.exe start`
- driver-loading instructions
- DeviceIoControl / IOCTL execution
- PoC compilation/execution
- AV/EDR disabling or bypass

## Privacy / external queries

When online enrichment is enabled, the Collector can send public technical identifiers such as driver filename, SHA-256 and CVE ID to GitHub and NVD APIs.

For strict data-egress environments:

```env
DRS_ONLINE_ENRICHMENT=false
```

All local evidence and static source links remain available.


## Bundled exploit intelligence

DriverRiskScout 2.3 displays supplied `exploit-db.json` records in a dedicated table:

- CVE
- research/exploit type
- CVSS
- description
- source-provided `Verified` flag
- direct reference URL
- applicability limitation

The source `Verified` flag is not reinterpreted as independent DriverRiskScout verification.

A driver filename match is not sufficient to declare vulnerability when the supplied record does not provide an affected version/build range.
