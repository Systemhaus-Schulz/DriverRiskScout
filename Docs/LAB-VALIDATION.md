# Lab Validation Mode

DriverRiskScout 2.2.1 adds a non-invasive Lab Validation Mode.

## What it does

For each prioritized driver, the scanner correlates:

- current `Win32_SystemDriver` state,
- existing Code Integrity events,
- existing driver/service installation events,
- existing Sysmon driver-load events,
- HVCI state,
- Microsoft vulnerable-driver blocklist state,
- enforced App Control policy count,
- device/ACL/primitive evidence already collected by DriverRiskScout.

It then shows:

- `LabValidationReadinessScore`
- runtime state
- registered service state
- matching Code Integrity event count
- matching install/service event count
- matching Sysmon driver-load event count
- block evidence / confidence

## Safety boundary

This mode does not:

```text
sc.exe create
sc.exe start
DeviceIoControl
IOCTL execution
driver loading
PoC download/build/run
```

Those actions would turn DriverRiskScout from an assessment product into an active exploitation/privilege-escalation harness.

## Intended workflow

1. Scan the endpoint.
2. Open the driver's Investigation page.
3. Review exact vulnerability evidence and external research.
4. Review Current/Potential/PrivEsc scores.
5. Review Lab Validation telemetry.
6. If deeper reproduction is justified, perform it separately in a disposable, isolated lab under your own testing procedure.
7. Run DriverRiskScout again; it will correlate resulting Code Integrity / driver-load / service telemetry if Windows logged it.

This preserves a clear separation between the security assessment product and invasive exploit reproduction.
