# DriverRiskScout 3.1 Driver Package Intelligence

## Objective

Move from file-only observations to package provenance without turning DriverRiskScout into a driver installer/uninstaller.

## Evidence sources

1. `pnputil /enum-drivers /devices /files /format xml`
2. `Win32_PnPSignedDriver`
3. `Win32_PnPEntity`
4. optional `Get-WindowsDriver -Online -All`
5. INF text metadata
6. `Get-AuthenticodeSignature` for catalog signature state
7. optional local `signtool.exe verify /pa /c` for catalog membership
8. existing DriverRiskScout driver inventory and Code Integrity telemetry

## Trust interpretation

`Verified`
: Catalog signature is valid and available package files checked with SignTool succeeded.

`CatalogSignatureValidMembershipNotVerified`
: Catalog signature is valid, but full file-membership verification could not be performed, usually because SignTool is unavailable.

`CatalogMissing`
: A package catalog could not be resolved.

`CatalogSignatureIssue`
: Catalog signature is not valid/available according to Authenticode inspection.

`CatalogMembershipFailure`
: SignTool reported one or more checked package files did not verify against the package catalog.

These are package-integrity states, not vulnerability findings.

## Package fingerprint

The fingerprint deliberately excludes machine-specific paths and device IDs. That makes the package representation suitable for cross-host comparison.

Included fields:

- original INF
- provider
- class
- driver version
- INF SHA256
- catalog SHA256
- catalog signer thumbprint
- sorted relative package file paths + SHA256

## Hardware Exposure

The score is explainable and independent from exploitability:

- +30: at least one bound PnP device
- +15: at least one bound device is started
- +20: a package `.sys` is currently running
- +25: package is reported boot-critical
- +5: System/Storage/SCSI/HDC/Net/Display class
- +5: five or more devices

Maximum: 100.

## Golden baseline

The baseline is an allow-inventory snapshot and is only created through the explicit `-WritePackageBaselinePath` parameter.

Comparison does not automatically change the baseline.

`SameVersionDifferentFingerprint` is separated from a normal package-version change because it can indicate repackaging, vendor re-release, corruption, or tampering and therefore merits provenance validation.

## Remediation safety

DriverRiskScout only recommends:

- identify package/device ownership
- validate vendor package/source
- test compatibility on non-critical hardware
- use supported Windows/vendor package-management workflows
- re-run assessment

The tool does not automatically remove a package and never deletes or edits files inside DriverStore.
