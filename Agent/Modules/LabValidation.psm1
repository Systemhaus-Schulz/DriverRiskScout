Set-StrictMode -Version 2.0

function Get-DRSLabEventText {
    param($Event)
    $parts=@()
    foreach($name in @('Message','ImageLoaded','ServiceName','ImagePath','Driver','Path','ProviderName','Id')){
        try{
            $v=$Event.$name
            if($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)){$parts += [string]$v}
        }catch{}
    }
    return ($parts -join ' ')
}

function Get-DRSLabValidationAssessment {
    param(
        $Finding,
        $Protection,
        $AppControl,
        [array]$CodeIntegrityEvents,
        [array]$DriverInstallEvents,
        [array]$SysmonDriverEvents
    )

    $path=[string]$Finding.Path
    $name=[string]$Finding.FileName
    $services=@(([string]$Finding.DriverServices -split ',')|ForEach-Object{$_.Trim()}|Where-Object{$_})

    $matchPattern=[regex]::Escape($name)
    $ci=@($CodeIntegrityEvents|Where-Object{(Get-DRSLabEventText $_) -match $matchPattern})
    $install=@($DriverInstallEvents|Where-Object{(Get-DRSLabEventText $_) -match $matchPattern})
    $sysmon=@($SysmonDriverEvents|Where-Object{(Get-DRSLabEventText $_) -match $matchPattern})

    $isAdmin=$false
    try{
        $isAdmin=[Security.Principal.WindowsPrincipal]::new(
            [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }catch{}

    $serviceState='Not observed'
    $serviceDetails=@()
    try{
        $drivers=@(Get-CimInstance Win32_SystemDriver -ErrorAction Stop|Where-Object{
            ([string]$_.PathName -match $matchPattern) -or ($services -contains [string]$_.Name)
        })
        if($drivers.Count){
            $serviceState=(@($drivers|ForEach-Object{"$($_.Name):$($_.State)/$($_.StartMode)"}) -join '; ')
            $serviceDetails=@($drivers|Select-Object Name,DisplayName,State,StartMode,PathName)
        }
    }catch{}

    $blockEvidence='Not observed'
    $blockConfidence='Low'
    if($ci.Count -gt 0){
        $blockEvidence='Code Integrity telemetry references this driver'
        $blockConfidence='Medium'
    }
    if([bool]$Finding.MicrosoftBlocklistExact -and [bool]$Protection.VulnerableDriverBlocklistEnabled){
        $blockEvidence='Exact Microsoft blocklist evidence plus local blocklist enabled'
        $blockConfidence='High'
    }

    $readiness=0
    $why=New-Object System.Collections.Generic.List[string]
    if([string]$Finding.Classification -eq 'Known'){$readiness+=30;$why.Add('+30 exact/known vulnerability evidence')}
    if([bool]$Finding.Running){$readiness+=25;$why.Add('+25 driver already running')}
    elseif($serviceDetails.Count){$readiness+=10;$why.Add('+10 matching driver service is registered')}
    if(-not [string]::IsNullOrWhiteSpace([string]$Finding.PresentDevices)){$readiness+=15;$why.Add('+15 live device observed')}
    if([bool]$Finding.BroadDeviceAcl){$readiness+=15;$why.Add('+15 broad device ACL indicated')}
    if(-not [string]::IsNullOrWhiteSpace([string]$Finding.Primitive) -and [string]$Finding.Primitive -notmatch '^(Unknown|See intelligence source)$'){
        $readiness+=15;$why.Add('+15 concrete primitive evidence')
    }
    $readiness=[Math]::Min(100,$readiness)

    $status=if([bool]$Finding.Running){'Active driver - investigate current exposure'}
            elseif($ci.Count -gt 0){'Prior/blocked load-related telemetry observed'}
            elseif($serviceDetails.Count){'Registered but not currently running'}
            else{'No active/registered runtime state observed'}

    [pscustomobject]@{
        FileName=$name
        Path=$path
        LabValidationReadinessScore=$readiness
        RuntimeStatus=$status
        IsAdministratorSession=$isAdmin
        RegisteredServiceState=$serviceState
        MatchingCodeIntegrityEvents=$ci.Count
        MatchingDriverInstallEvents=$install.Count
        MatchingSysmonDriverLoadEvents=$sysmon.Count
        BlockEvidence=$blockEvidence
        BlockEvidenceConfidence=$blockConfidence
        HVCIEnabled=[bool]$Protection.HVCIRegistryEnabled
        VulnerableDriverBlocklistEnabled=[bool]$Protection.VulnerableDriverBlocklistEnabled
        EnforcedAppControlPolicies=[int]$AppControl.EnforcedCount
        Why=($why -join '; ')
        SafeConclusion='DriverRiskScout does not create/start the service or send IOCTLs. Use the observed runtime/policy telemetry to decide whether a separate isolated lab reproduction is warranted.'
        ProhibitedActions='No automatic sc.exe create/start; no driver loading; no DeviceIoControl/IOCTL execution; no PoC download/build/run.'
    }
}

function New-DRSLabValidationRecords {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        $Protection,
        $AppControl,
        [AllowNull()][AllowEmptyCollection()][array]$CodeIntegrityEvents=@(),
        [AllowNull()][AllowEmptyCollection()][array]$DriverInstallEvents=@(),
        [AllowNull()][AllowEmptyCollection()][array]$SysmonDriverEvents=@()
    )
    foreach($f in @($Findings)){
        Get-DRSLabValidationAssessment -Finding $f -Protection $Protection -AppControl $AppControl `
          -CodeIntegrityEvents $CodeIntegrityEvents -DriverInstallEvents $DriverInstallEvents -SysmonDriverEvents $SysmonDriverEvents
    }
}

Export-ModuleMember -Function *
