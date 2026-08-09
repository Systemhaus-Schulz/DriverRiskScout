/* DriverRiskScout defensive YARA heuristics.
   These rules identify review-worthy Windows kernel-driver characteristics.
   A match is NOT proof of a vulnerability or exploitability. */

rule DRS_Process_Termination_APIs
{
    meta:
        description = "Kernel driver imports/strings associated with process termination"
        purpose = "defensive triage"
    strings:
        $a1 = "ZwTerminateProcess" ascii wide
        $a2 = "PsLookupProcessByProcessId" ascii wide
        $a3 = "ObOpenObjectByPointer" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($a*)
}

rule DRS_Kernel_Physical_Memory_APIs
{
    meta:
        description = "Kernel driver strings associated with kernel/physical memory mapping"
        purpose = "defensive triage"
    strings:
        $m1 = "MmMapIoSpace" ascii wide
        $m2 = "MmMapIoSpaceEx" ascii wide
        $m3 = "MmMapLockedPagesSpecifyCache" ascii wide
        $m4 = "MmCopyMemory" ascii wide
        $m5 = "MmMapLockedPages" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($m*)
}

rule DRS_Device_Exposure_APIs
{
    meta:
        description = "Kernel driver exposes a device/symbolic-link interface"
        purpose = "defensive triage"
    strings:
        $d1 = "IoCreateDevice" ascii wide
        $d2 = "IoCreateDeviceSecure" ascii wide
        $d3 = "IoCreateSymbolicLink" ascii wide
        $d4 = "\\DosDevices\\" ascii wide
        $d5 = "\\Device\\" ascii wide
    condition:
        uint16(0) == 0x5A4D and (($d1 or $d2) and 1 of ($d3,$d4,$d5))
}

rule DRS_User_Buffer_Handling_APIs
{
    meta:
        description = "Kernel driver contains user-buffer validation/mapping APIs"
        purpose = "defensive triage"
    strings:
        $b1 = "ProbeForRead" ascii wide
        $b2 = "ProbeForWrite" ascii wide
        $b3 = "MmProbeAndLockPages" ascii wide
        $b4 = "MmGetSystemAddressForMdlSafe" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($b*)
}
