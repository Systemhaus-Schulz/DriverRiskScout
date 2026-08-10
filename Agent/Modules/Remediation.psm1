Set-StrictMode -Version 2.0

function Get-DRSRemediationProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSRemediationPlan {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        [AllowNull()][AllowEmptyCollection()][array]$Applicability=@(),
        [AllowNull()][AllowEmptyCollection()][array]$PolicySimulation=@(),
        [AllowNull()][AllowEmptyCollection()][array]$Lineages=@()
    )
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($f in @($Findings)){
        $running=[bool]$f.Running
        $priority=[string]$f.Priority
        $urgency=$(if($priority -eq 'Critical'){'Immediate'}elseif($priority -eq 'High'){'High'}elseif($priority -eq 'Medium'){'Planned'}else{'Routine'})
        $steps=[System.Collections.Generic.List[string]]::new()
        $steps.Add('Identify the owning application, hardware package and business dependency.')|Out-Null
        $steps.Add('Check the vendor for a fixed/supported driver version before removal.')|Out-Null
        if($running){$steps.Add('Plan a maintenance window because the driver is currently loaded and replacement may require a reboot.')|Out-Null}
        $steps.Add('Update or remove the obsolete/vulnerable vendor package through the supported deployment method.')|Out-Null
        $steps.Add('Verify HVCI, vulnerable-driver blocklist and App Control posture after remediation.')|Out-Null
        $steps.Add('Re-run DriverRiskScout and confirm the old SHA256 is absent or no longer active.')|Out-Null
        $validation=[System.Collections.Generic.List[string]]::new()
        $validation.Add("Get-FileHash -LiteralPath '$([string]$f.Path)' -Algorithm SHA256")|Out-Null
        $firstService=''
        if($f.DriverServices){
            $serviceParts=@([string]$f.DriverServices -split ',')
            if($serviceParts.Count -gt 0){$firstService=$serviceParts[0].Trim()}
        }
        if($firstService){
            $validation.Add("sc.exe query `"$firstService`"")|Out-Null
        } else {
            $driverName=[IO.Path]::GetFileName([string]$f.Path)
            $validation.Add("Get-CimInstance Win32_SystemDriver | Where-Object { `$_.PathName -like '*$driverName*' }")|Out-Null
        }
        $rows.Add([pscustomobject]@{
            ItemType='Finding';Driver=[string]$f.FileName;Path=[string]$f.Path;SHA256=[string]$f.SHA256;CVE=[string]$f.CVEs
            Priority=$priority;Urgency=$urgency;ActionType=$(if($f.Classification -eq 'Known'){'Update/Remove'}else{'Review/Update'})
            RebootLikely=$running;BusinessImpact=$(if($running){'Medium - loaded kernel component'}else{'Low to Medium'})
            Summary=[string]$f.RecommendedAction;Steps=$steps.ToArray();ValidationCommands=$validation.ToArray()
        })|Out-Null
    }
    foreach($a in @($Applicability|Where-Object {$_.ApplicabilityStatus -in @('Affected','Confirmed')})){
        if(@($rows|Where-Object {$_.Path -eq $a.Path -and $_.CVE -match [regex]::Escape([string]$a.CVE)}).Count){continue}
        $rows.Add([pscustomobject]@{
            ItemType='CVE Applicability';Driver=[string]$a.FileName;Path=[string]$a.Path;SHA256=[string]$a.SHA256;CVE=[string]$a.CVE
            Priority=$(if([bool](Get-DRSRemediationProp $a 'CisaKevLive' $false) -or [bool](Get-DRSRemediationProp $a 'CisaKev' $false)){'High'}else{'Medium'})
            Urgency=$(if([bool](Get-DRSRemediationProp $a 'CisaKevLive' $false) -or [bool](Get-DRSRemediationProp $a 'CisaKev' $false)){'High - known exploited vulnerability'}else{'Planned'})
            ActionType='Patch/Update';RebootLikely=$true;BusinessImpact='Medium'
            Summary=[string]$a.ApplicabilityReason
            Steps=@('Confirm the installed Windows/vendor build and the documented fixed version.','Apply the supported security/vendor update.','Restart if required by the vendor or Windows servicing.','Re-run DriverRiskScout and verify applicability changes to NotAffected.')
            ValidationCommands=@("Get-Item -LiteralPath '$([string]$a.Path)' | Select-Object FullName,@{n='FileVersion';e={`$_.VersionInfo.FileVersion}}","Get-FileHash -LiteralPath '$([string]$a.Path)' -Algorithm SHA256")
        })|Out-Null
    }
    foreach($p in @($PolicySimulation|Where-Object PolicyGap)){
        $rows.Add([pscustomobject]@{
            ItemType='Policy Gap';Driver=[string]$p.FileName;Path=[string]$p.Path;SHA256=[string]$p.SHA256;CVE=''
            Priority=$(if($p.Running){'High'}else{'Medium'});Urgency=$(if($p.Running){'High'}else{'Planned'})
            ActionType='Policy Review';RebootLikely=$false;BusinessImpact='Potential compatibility impact if later blocked'
            Summary='Latest Microsoft recommended blocklist contains this exact hash but the scan source did not report an exact Microsoft blocklist match.'
            Steps=@('Confirm the latest Microsoft blocklist package and local Windows/App Control policy versions.','Test the latest blocklist in App Control audit mode before enforcement.','Validate business-critical devices/software against audit events.','Roll out the supported blocklist policy only after compatibility testing.')
            ValidationCommands=@("Get-FileHash -LiteralPath '$([string]$p.Path)' -Algorithm SHA256","CiTool.exe -lp -json")
        })|Out-Null
    }
    foreach($l in @($Lineages|Where-Object OlderVulnerableCopies -gt 0)){
        $rows.Add([pscustomobject]@{
            ItemType='Driver Lineage';Driver=[string]$l.Identity;Path='';SHA256='';CVE=''
            Priority='Medium';Urgency='Planned';ActionType='DriverStore cleanup review';RebootLikely=$false;BusinessImpact='Low to Medium'
            Summary="$($l.OlderVulnerableCopies) older vulnerable/blocked copy or copies remain while newer versions are also present."
            Steps=@('Identify which package owns each retained DriverStore copy.','Confirm the older copy is not required for rollback or attached hardware.','Use the vendor/Windows supported package-removal workflow if cleanup is approved.','Re-run DriverRiskScout and verify the lineage no longer contains the vulnerable historical copy.')
            ValidationCommands=@("pnputil.exe /enum-drivers")
        })|Out-Null
    }
    return $rows.ToArray()
}


function New-DRSPackageRemediationActions {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Packages=@(),
        [AllowNull()][AllowEmptyCollection()][array]$DeviceProblems=@(),
        [AllowNull()][AllowEmptyCollection()][array]$BaselineChanges=@()
    )
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($p in @($Packages)){
        if($p.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')){
            $rows.Add([pscustomobject]@{
                ItemType='Driver Package Trust';Driver=(@($p.SysFiles|Select-Object -First 1) -join '');Path=[string]$p.DriverStorePath;SHA256='';CVE=''
                Priority=$(if($p.DevicesCount -gt 0){'High'}else{'Medium'});Urgency=$(if($p.DevicesCount -gt 0){'High'}else{'Planned'})
                ActionType='Package integrity review';RebootLikely=($p.StartedDevices -gt 0);BusinessImpact=$(if($p.DevicesCount -gt 0){'Medium to High - package is device-bound'}else{'Low to Medium'})
                Summary="Driver package $($p.PublishedName) trust state is $($p.TrustStatus)."
                Steps=@('Confirm the package source and vendor-supported version.','Review the INF, catalog signature and package file membership evidence.','If replacement is required, obtain a clean package from the OEM or Windows Update and test it on a non-critical device first.','Use the supported package update/removal workflow; do not manually alter DriverStore files.','Re-run DriverRiskScout and confirm package trust returns to Verified or an understood signature-only state.')
                ValidationCommands=@("pnputil.exe /enum-drivers /devices /files /format xml","Get-AuthenticodeSignature -FilePath '$([string]$p.CatalogPath)'")
            })|Out-Null
        }
        if($p.Unused){
            $rows.Add([pscustomobject]@{
                ItemType='Unused Driver Package';Driver=(@($p.SysFiles|Select-Object -First 1) -join '');Path=[string]$p.DriverStorePath;SHA256='';CVE=''
                Priority='Low';Urgency='Routine';ActionType='Package footprint review';RebootLikely=$false;BusinessImpact='Potential device/rollback impact if removed without validation'
                Summary="Third-party package $($p.PublishedName) currently has zero bound PnP devices."
                Steps=@('Confirm no disconnected/seasonal hardware or software dependency requires the package.','Check whether the package is retained intentionally for rollback or recovery.','Test any cleanup decision on a non-critical system.','Use Windows-supported driver-package management rather than deleting DriverStore files directly.')
                ValidationCommands=@("pnputil.exe /enum-drivers /devices /files /format xml")
            })|Out-Null
        }
    }
    foreach($d in @($DeviceProblems)){
        $rows.Add([pscustomobject]@{
            ItemType='PnP Device Problem';Driver='';Path='';SHA256='';CVE=''
            Priority=$(if([int]$d.ConfigManagerErrorCode -ne 0){'Medium'}else{'Low'});Urgency='Planned';ActionType='Device/driver repair'
            RebootLikely=$false;BusinessImpact='Depends on affected device'
            Summary="$($d.DeviceName) reports status '$($d.Status)' and ConfigManagerErrorCode $($d.ConfigManagerErrorCode); INF=$($d.InfName)."
            Steps=@('Identify the device business function and confirm whether it is currently required.','Review Device Manager/PNP status and the bound driver package.','Update or reinstall the vendor-supported package if the problem is driver-related.','Re-run DriverRiskScout and confirm the problem code clears.')
            ValidationCommands=@("Get-CimInstance Win32_PnPEntity | Where-Object { `$_.PNPDeviceID -eq '$([string]$d.DeviceID)' } | Select-Object Name,Status,ConfigManagerErrorCode,PNPDeviceID")
        })|Out-Null
    }
    foreach($b in @($BaselineChanges)){
        $rows.Add([pscustomobject]@{
            ItemType='Golden Package Baseline';Driver=[string]$b.PublishedName;Path='';SHA256='';CVE=''
            Priority=[string]$b.Severity;Urgency=$(if($b.Severity -eq 'High'){'High'}else{'Planned'});ActionType='Package drift investigation'
            RebootLikely=$false;BusinessImpact='Unknown until package ownership is confirmed'
            Summary=[string]$b.Reason
            Steps=@('Confirm whether the package change was approved and expected.','Compare provider, version, INF/catalog hashes and package fingerprint with the golden baseline.','For same-version/different-fingerprint drift, validate package provenance before allowing it broadly.','If unexpected, investigate deployment history and endpoint telemetry.')
            ValidationCommands=@("pnputil.exe /enum-drivers /devices /files /format xml")
        })|Out-Null
    }
    return $rows.ToArray()
}

Export-ModuleMember -Function *
