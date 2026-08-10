Set-StrictMode -Version 2.0

function Get-DRSInstalledApplications {
    $paths=@(
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $out=@()
    foreach($p in $paths){
        try{
            $out += @(Get-ItemProperty $p -ErrorAction SilentlyContinue |
                Where-Object DisplayName |
                Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,InstallLocation)
        }catch{}
    }
    return @($out)
}

function Get-DRSSecurityProducts {
    param([string]$ProfilePath,[AllowNull()][AllowEmptyCollection()][array]$DriverInventory=@())

    $profiles=@()
    if($ProfilePath -and (Test-Path $ProfilePath -PathType Leaf)){
        try{$profiles=@((Get-Content $ProfilePath -Raw | ConvertFrom-Json -AsHashtable -Depth 20))}catch{}
    }

    $services=@();$processes=@();$apps=Get-DRSInstalledApplications;$sc=@()
    try{$services=@(Get-CimInstance Win32_Service -ErrorAction Stop)}catch{}
    try{$processes=@(Get-Process -ErrorAction SilentlyContinue | Select-Object ProcessName,Id,Path,Company)}catch{}
    try{$sc=@(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)}catch{}

    $defender=$null
    try{
        $m=Get-MpComputerStatus -ErrorAction Stop
        $defender=[ordered]@{
            Product='Microsoft Defender Antivirus'
            Source='Get-MpComputerStatus'
            AMRunningMode=[string]$m.AMRunningMode
            AntivirusEnabled=[bool]$m.AntivirusEnabled
            AMServiceEnabled=[bool]$m.AMServiceEnabled
            RealTimeProtectionEnabled=[bool]$m.RealTimeProtectionEnabled
            BehaviorMonitorEnabled=[bool]$m.BehaviorMonitorEnabled
            IoavProtectionEnabled=[bool]$m.IoavProtectionEnabled
            NISEnabled=[bool]$m.NISEnabled
            IsTamperProtected=[bool]$m.IsTamperProtected
            EngineVersion=[string]$m.AMEngineVersion
            ProductVersion=[string]$m.AMProductVersion
            SignatureVersion=[string]$m.AntivirusSignatureVersion
            SignatureAge=[int]$m.AntivirusSignatureAge
            Active=([string]$m.AMRunningMode -match 'Normal|EDR Block')
        }
    }catch{}

    $results=New-Object System.Collections.Generic.List[object]

    foreach($p in $profiles){
        $name=[string]$p.Name
        $svcPatterns=@($p.Services)
        $procPatterns=@($p.Processes)
        $appPatterns=@($p.Applications)
        $publishers=@($p.Publishers)
        $driverPatterns=@($p.DriverPatterns)
        $matchedSvc=@($services | Where-Object {
            $n=[string]$_.Name;$d=[string]$_.DisplayName
            @($svcPatterns | Where-Object {$n -like $_ -or $d -like $_}).Count -gt 0
        })
        $matchedProc=@($processes | Where-Object {
            $n=[string]$_.ProcessName
            @($procPatterns | Where-Object {$n -like $_}).Count -gt 0
        })
        $matchedApps=@($apps | Where-Object {
            $dn=[string]$_.DisplayName;$pub=[string]$_.Publisher
            (@($appPatterns | Where-Object {$dn -like $_}).Count -gt 0) -or
            (@($publishers | Where-Object {$pub -like $_}).Count -gt 0)
        })
        $matchedDrivers=@($DriverInventory | Where-Object {
            $fn=[string]$_.FileName
            @($driverPatterns | Where-Object {$fn -like $_}).Count -gt 0
        })
        $matchedSC=@($sc | Where-Object {
            $dn=[string]$_.displayName
            ($dn -like "*$name*") -or (@($appPatterns | Where-Object {$dn -like $_}).Count -gt 0)
        })

        $evidence=0
        if($matchedSC.Count){$evidence+=35}
        if(@($matchedSvc|Where-Object State -eq 'Running').Count){$evidence+=30}
        if($matchedProc.Count){$evidence+=20}
        if($matchedApps.Count){$evidence+=15}
        if($matchedDrivers.Count){$evidence+=10}
        if($evidence -eq 0){continue}

        $results.Add([pscustomobject]@{
            Product=$name
            Confidence=[Math]::Min(100,$evidence)
            RegisteredWithSecurityCenter=($matchedSC.Count -gt 0)
            Installed=($matchedApps.Count -gt 0)
            RunningServices=(@($matchedSvc|Where-Object State -eq 'Running'|Select-Object -ExpandProperty Name) -join ',')
            AllMatchedServices=(@($matchedSvc|Select-Object -ExpandProperty Name) -join ',')
            RunningProcesses=(@($matchedProc|Select-Object -ExpandProperty ProcessName -Unique) -join ',')
            Versions=(@($matchedApps|Select-Object -ExpandProperty DisplayVersion -Unique) -join ',')
            Publishers=(@($matchedApps|Select-Object -ExpandProperty Publisher -Unique) -join ',')
            SecurityDrivers=(@($matchedDrivers|Select-Object -ExpandProperty FileName -Unique) -join ',')
            Active=((@($matchedSvc|Where-Object State -eq 'Running').Count -gt 0) -or $matchedProc.Count -gt 0 -or $matchedSC.Count -gt 0)
            Evidence="SecurityCenter=$($matchedSC.Count);RunningServices=$(@($matchedSvc|Where-Object State -eq 'Running').Count);Processes=$($matchedProc.Count);InstalledApps=$($matchedApps.Count);Drivers=$($matchedDrivers.Count)"
        }) | Out-Null
    }

    if($defender){
        $existing=@($results|Where-Object Product -eq 'Microsoft Defender Antivirus')
        if($existing.Count -eq 0){
            $results.Add([pscustomobject]@{
                Product='Microsoft Defender Antivirus';Confidence=100;RegisteredWithSecurityCenter=(@($sc|Where-Object displayName -match 'Defender').Count -gt 0);
                Installed=$true;RunningServices=$(if($defender.AMServiceEnabled){'WinDefend'}else{''});AllMatchedServices='WinDefend';
                RunningProcesses=$(if($defender.AMServiceEnabled){'MsMpEng'}else{''});SecurityDrivers=(@($DriverInventory|Where-Object { $_.FileName -in @('WdBoot.sys','WdFilter.sys','WdNisDrv.sys') }|Select-Object -ExpandProperty FileName -Unique) -join ',');Versions=$defender.ProductVersion;Publishers='Microsoft Corporation';
                Active=$defender.Active;Evidence="AMRunningMode=$($defender.AMRunningMode);AV=$($defender.AntivirusEnabled);Realtime=$($defender.RealTimeProtectionEnabled)"
            })|Out-Null
        }
    }

    return [pscustomobject]@{
        Products=@($results|Sort-Object -Property @{Expression='Confidence';Descending=$true},Product)
        Defender=$defender
        SecurityCenterProducts=@($sc|ForEach-Object{[pscustomobject]@{
            DisplayName=[string]$_.displayName
            ProductState=[string]$_.productState
            SignedProductExe=[string]$_.pathToSignedProductExe
            SignedReportingExe=[string]$_.pathToSignedReportingExe
        }})
    }
}

Export-ModuleMember -Function *
