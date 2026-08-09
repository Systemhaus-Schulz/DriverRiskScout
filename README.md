## DriverRiskScout

**DriverRiskScout** is a defensive Windows driver security assessment tool designed to identify potentially vulnerable, outdated, suspicious, or known-abused kernel drivers.

The tool performs a **read-only analysis** of installed and stored Windows drivers and correlates the results with multiple detection sources, including the **LOLDrivers project**, the **Microsoft vulnerable driver blocklist**, and additional customizable BYOVD detection profiles.

DriverRiskScout does **not** load drivers, send IOCTL requests, exploit vulnerabilities, terminate processes, or modify Windows security settings. Its purpose is to provide administrators, security analysts, penetration testers, and SOC teams with a safe way to assess the driver attack surface of Windows systems.

### Key Features

* Inventory of installed Windows kernel drivers
* Detection of known vulnerable or abused drivers
* Integration with **LOLDrivers**
* Comparison against the **Microsoft Vulnerable Driver Blocklist**
* Support for custom **BYOVD detection profiles**
* SHA256/hash-based driver identification
* Detection of suspicious driver characteristics
* Identification of stale drivers inside the Windows DriverStore
* Baseline comparison to identify driver changes between scans
* Severity-based findings
* Detailed HTML security report
* NDJSON output for integration with **Wazuh / SIEM environments**
* Designed for defensive security assessments and system hardening

### Security Approach

DriverRiskScout follows a deliberately passive assessment model.

It does **not**:

* exploit vulnerable drivers
* communicate with drivers through IOCTLs
* load or unload kernel drivers
* disable Microsoft Defender or EDR products
* modify security controls
* terminate processes
* perform privilege escalation

This makes DriverRiskScout suitable for analyzing production systems where active driver exploitation or intrusive testing would not be appropriate.

### Typical Use Cases

DriverRiskScout can be used for:

* Windows security audits
* BYOVD exposure assessments
* SOC investigations
* penetration-testing preparation
* vulnerability management
* driver inventory analysis
* system-hardening projects
* detection engineering
* Wazuh/SIEM integration
* identifying legacy or forgotten drivers

The goal of DriverRiskScout is simple:

**Know which kernel drivers are present before an attacker finds a way to abuse them.**
