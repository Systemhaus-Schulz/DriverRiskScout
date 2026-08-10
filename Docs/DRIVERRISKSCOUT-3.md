# DriverRiskScout 3.0 architecture

## Pipeline

1. Prepare a versioned intelligence snapshot.
2. Run the read-only kernel-driver core.
3. Enrich findings with exploitability and CVE applicability.
4. Overlay live KEV/LOLDrivers/Microsoft blocklist intelligence.
5. Simulate current-vs-latest policy coverage.
6. Correlate timeline, lineage and signer evidence.
7. Produce remediation actions and evidence graphs.
8. Export local reports/Wazuh events.
9. Optionally submit the report to the Collector.

## Intelligence cache

`CacheRoot\intelligence\manifest.json` records each source URL, local path, fetch time, SHA256, status and refresh error.

Refresh failures do not destroy the previous cache.

## Microsoft policy terminology

`CoverageGapCandidate` deliberately does not mean "Windows would allow this driver."

The core can compare against the local Windows **example policy XML** when it exists. Active App Control policies may be binary CIP files and can differ from the example policy. Therefore the 3.0 result is a coverage comparison and remediation signal, not a definitive App Control policy-decision emulator.

Microsoft recommends testing updated block policies in audit mode before enforcement because driver blocks can cause compatibility failures.

## Fleet remediation

The Collector does not mutate endpoints. Open/Resolved is inferred from whether the same host+driver SHA256 is present in that host's latest DriverRiskScout finding snapshot.
