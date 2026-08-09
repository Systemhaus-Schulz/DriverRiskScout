# DriverRiskScout

**DriverRiskScout** is a defensive Windows driver security assessment tool for identifying known vulnerable, suspicious, legacy, and potentially abusable kernel drivers.

It inventories Windows drivers and correlates them with multiple security intelligence sources, including **LOLDrivers**, the **Microsoft Vulnerable Driver Blocklist**, and additional customizable **BYOVD detection profiles**.

DriverRiskScout is deliberately designed as a **read-only assessment tool**.

It does **not** exploit drivers, send IOCTL requests, load drivers, terminate processes, disable security products, or modify Windows security controls.

---

## Why DriverRiskScout?

Kernel drivers operate at one of the highest privilege levels on Windows systems.

A legitimately signed but vulnerable driver can potentially be abused by an attacker to gain kernel-level capabilities. This technique is commonly referred to as:

**BYOVD – Bring Your Own Vulnerable Driver**

Attackers may use vulnerable drivers to bypass or interfere with security mechanisms such as:

* Endpoint Detection and Response
* Antivirus software
* process protections
* kernel protections
* security monitoring
* privileged access controls

DriverRiskScout helps administrators and security professionals identify potentially risky drivers **before they become useful to an attacker**.

---

## Features

DriverRiskScout currently provides:

* Windows driver inventory
* SHA256-based driver identification
* Detection of known vulnerable drivers
* Detection of drivers known to be abused in attacks
* Integration with **LOLDrivers**
* Comparison against the **Microsoft Vulnerable Driver Blocklist**
* Support for additional custom BYOVD detection profiles
* Detection of suspicious driver characteristics
* DriverStore analysis
* Detection of stale DriverStore packages
* Severity classification
* Baseline comparison
* Change detection between scans
* Detailed HTML reporting
* NDJSON output
* Wazuh / SIEM integration support
* Read-only security assessment

---

## Security Model

DriverRiskScout was intentionally developed to avoid active exploitation.

The tool does **not**:

* send IOCTL requests
* attempt driver exploitation
* load vulnerable drivers
* unload kernel drivers
* disable Microsoft Defender
* disable EDR products
* terminate security processes
* modify the Windows registry for exploitation purposes
* change kernel security settings
* attempt privilege escalation

The assessment is based primarily on:

* driver metadata
* file hashes
* filesystem information
* installed driver information
* DriverStore information
* known vulnerable driver intelligence
* detection profiles

This makes DriverRiskScout suitable for defensive security assessments where actively interacting with kernel drivers would be inappropriate.

---

## Example

A typical DriverRiskScout scan may look similar to:

```text
=== DriverRiskScout 1.1.5 ===
Read-only assessment. No IOCTLs, exploitation, process termination,
driver loading or security-control changes are performed.

PowerShell runtime: 7.6.4

=== Threat intelligence ===
LOLDrivers entries loaded: 660
Microsoft blocklist source: Local Windows example policy
Exact hashes: 822
Bundled/custom BYOVD detection profiles: 5

=== Summary ===
Files inventoried: 909
Known findings:    1
Suspicious:        0
Critical/High:     0
Threat profiles:   0 match(es)
Stale DriverStore: 19
Baseline changes:  0
```

The exact number of detected drivers and threat-intelligence entries depends on the analyzed system and the available detection data.

---

## Requirements

DriverRiskScout is intended for Windows environments.

Recommended:

* Windows
* PowerShell 7
* Administrator privileges for complete driver visibility

Some information may still be available without administrative permissions, but running the assessment with elevated privileges provides more complete results.

---

## Running DriverRiskScout

Open **PowerShell 7** as Administrator.

Navigate to the DriverRiskScout directory:

```powershell
cd C:\Tools\DriverRiskScout
```

Run the main DriverRiskScout script.

For example:

```powershell
.\DriverRiskScout.ps1
```

> The exact script name may differ depending on the release package.

---

## Output

DriverRiskScout can generate multiple output formats for different use cases.

### Console Output

The console provides a quick summary of:

* inventoried drivers
* known findings
* suspicious findings
* Critical / High findings
* threat-profile matches
* stale DriverStore packages
* baseline changes

---

## HTML Report

DriverRiskScout generates a human-readable HTML security report.

The report is intended for:

* administrators
* penetration testers
* security analysts
* SOC teams
* customer documentation
* security assessments

Example:

```text
DriverRiskScout-report.html
```

The report can be opened locally in a web browser.

---

## Wazuh / SIEM Integration

DriverRiskScout can generate findings in **NDJSON** format.

Example:

```text
C:\ProgramData\DriverRiskScout\wazuh-driver-findings.ndjson
```

NDJSON output makes it easier to integrate DriverRiskScout findings into platforms such as:

* Wazuh
* Elasticsearch
* OpenSearch
* SIEM platforms
* log-processing pipelines
* custom SOC tooling

This allows driver findings to be correlated with other endpoint-security events.

---

## LOLDrivers Integration

DriverRiskScout can use intelligence from the **LOLDrivers** project.

LOLDrivers maintains information about legitimate Windows drivers that are vulnerable or have been observed being abused by attackers.

DriverRiskScout can correlate discovered driver hashes and metadata with this intelligence to identify known risks.

---

## Microsoft Vulnerable Driver Blocklist

Microsoft maintains a blocklist containing drivers considered vulnerable or potentially dangerous.

DriverRiskScout can compare discovered drivers against information derived from the Microsoft vulnerable driver blocklist.

This provides an additional detection source alongside community threat intelligence.

---

## BYOVD Detection Profiles

DriverRiskScout supports bundled and customizable detection profiles for identifying drivers associated with **Bring Your Own Vulnerable Driver** techniques.

Detection profiles can be used to describe known driver families or indicators beyond simple filename matching.

This allows DriverRiskScout to be extended as new vulnerable-driver techniques become known.

---

## DriverStore Analysis

Old driver packages may remain inside the Windows DriverStore even when they are no longer actively required.

DriverRiskScout can identify potentially stale DriverStore entries.

This is useful for:

* attack-surface reduction
* legacy-driver discovery
* system cleanup investigations
* identifying forgotten driver packages

A stale DriverStore entry is not automatically a security vulnerability.

It should be reviewed before removal.

---

## Baseline Monitoring

DriverRiskScout can compare the current driver state against a previous baseline.

This can help identify:

* newly installed drivers
* removed drivers
* changed driver files
* unexpected driver changes

Baseline monitoring can therefore complement normal vulnerability scanning.

---

## Severity

Findings may be classified according to their potential security relevance.

Examples include:

```text
Critical
High
Medium
Low
Informational
```

A detection does not automatically mean that a system has been compromised.

Findings should be reviewed together with:

* driver version
* hash
* system context
* driver usage
* vendor information
* Microsoft guidance
* threat intelligence

---

## Typical Use Cases

DriverRiskScout can be useful for:

### Windows Security Audits

Identify potentially vulnerable kernel drivers during security reviews.

### Penetration Testing Preparation

Assess whether known BYOVD-capable drivers already exist on a target system without actively exploiting them.

### Vulnerability Management

Add kernel-driver visibility to an existing vulnerability-management process.

### SOC Investigations

Check whether potentially abusable drivers exist during endpoint investigations.

### Incident Response

Identify drivers that may be relevant during forensic or security analysis.

### System Hardening

Find legacy or unnecessary drivers that increase the Windows kernel attack surface.

### Detection Engineering

Export findings to Wazuh or other SIEM platforms for further correlation.

---

## BYOVD

**Bring Your Own Vulnerable Driver** is a technique where an attacker introduces or abuses a legitimately signed but vulnerable kernel driver.

Because kernel drivers execute with extremely high privileges, a vulnerable driver may expose dangerous functionality to user-mode applications.

Depending on the vulnerability, this may allow attackers to perform actions such as:

* arbitrary kernel memory access
* process manipulation
* disabling security software
* privilege escalation
* kernel code execution

DriverRiskScout does **not** attempt any of these techniques.

It only attempts to identify potentially relevant drivers.

---

## False Positives

Not every detected driver represents an immediate vulnerability.

A finding can depend on factors such as:

* driver version
* operating system version
* configuration
* whether the driver is loaded
* whether a vulnerable interface is accessible
* vendor patches
* Microsoft mitigations

DriverRiskScout should therefore be used as an **assessment and investigation tool**, not as an automatic decision engine.

---

## Recommended Workflow

A typical assessment workflow could be:

```text
1. Run DriverRiskScout
        ↓
2. Review Critical / High findings
        ↓
3. Verify driver hash and version
        ↓
4. Check vendor and Microsoft information
        ↓
5. Determine whether the driver is required
        ↓
6. Update or remove unnecessary vulnerable drivers
        ↓
7. Run DriverRiskScout again
        ↓
8. Store the result as a new baseline
```

---

## Defensive Use

DriverRiskScout is developed for:

* defensive security
* authorized penetration testing
* vulnerability assessment
* system administration
* incident response
* security research
* educational purposes

Only analyze systems that you own or have explicit authorization to assess.

---

## Disclaimer

DriverRiskScout is provided for security assessment and research purposes.

The detection of a driver does not necessarily mean that the driver is exploitable on the analyzed system.

Likewise, the absence of a finding does not guarantee that a system is secure.

Always validate findings independently before making changes to production systems.

The author assumes no responsibility for damage, data loss, system outages, or other consequences resulting from the use of this software.

---

## Project Philosophy

DriverRiskScout follows a simple principle:

> **Detect dangerous kernel exposure without becoming an exploitation tool itself.**

The focus is on visibility, threat intelligence, and defensive assessment.

---

## Roadmap

Possible future improvements include:

* additional vulnerable-driver intelligence sources
* improved DriverStore correlation
* improved driver version analysis
* extended BYOVD profiles
* enhanced Wazuh integration
* additional SIEM export formats
* improved baseline comparison
* risk scoring
* automated threat-intelligence updates
* improved reporting
* digital-signature analysis
* certificate and signer reputation analysis

---

## Contributing

Contributions, bug reports, detection profiles, and suggestions are welcome.

If you discover:

* a false positive
* a missing vulnerable driver
* an incorrect detection
* an additional BYOVD indicator

please open an issue or submit a pull request.

When contributing detection logic, please include references to reliable technical sources whenever possible.

---

## License

See the repository's `LICENSE` file for licensing information.

---

## Author

**Systemhaus Schulz**

IT Infrastructure · IT Security · Managed Services

https://www.systemhaus-schulz.de/

---

## Final Note

Windows driver security is often overlooked during traditional vulnerability assessments.

DriverRiskScout aims to make this part of the Windows attack surface more visible.

**Know which kernel drivers are present before an attacker finds a way to abuse them.**
