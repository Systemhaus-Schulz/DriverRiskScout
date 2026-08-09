Set-StrictMode -Version 2.0

function Get-DRSAppControlPolicies {
    $policies=@();$source='Unavailable';$error=''
    $ci=Get-Command CiTool.exe -ErrorAction SilentlyContinue
    if($ci){
        try{
            $raw=& $ci.Source -lp -json 2>$null
            if($LASTEXITCODE -eq 0 -and $raw){
                $o=($raw -join [Environment]::NewLine)|ConvertFrom-Json -Depth 30
                $policies=@($o.Policies)
                $source='CiTool -lp -json'
            }
        }catch{$error=$_.Exception.Message}
    }
    if($policies.Count -eq 0){
        try{
            $dir="$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active"
            $files=@(Get-ChildItem $dir -Filter '*.cip' -File -ErrorAction SilentlyContinue)
            $policies=@($files|ForEach-Object{[pscustomobject]@{
                PolicyID=$_.BaseName;FriendlyName=$_.Name;IsEnforced='Unknown';IsAuthorized='Unknown';
                IsSigned='Unknown';PlatformPolicy='Unknown';HasFileOnDisk=$true;Path=$_.FullName
            }})
            if($policies.Count){$source='Active CIP files'}
        }catch{$error=$_.Exception.Message}
    }
    return [pscustomobject]@{
        Source=$source
        Error=$error
        PolicyCount=$policies.Count
        EnforcedCount=@($policies|Where-Object{[string]$_.IsEnforced -match 'True|1'}).Count
        Policies=$policies
    }
}

function Get-DRSDriverPolicyAssessment {
    param($Finding,$Protection,$AppControl,[array]$CodeIntegrityEvents)

    if([bool]$Finding.Running){
        return [pscustomobject]@{Status='Observed loaded';Confidence='High';Reason='Driver is currently registered as running.'}
    }
    if([bool]$Finding.RecentLoad){
        return [pscustomobject]@{Status='Observed loaded recently';Confidence='High';Reason='Recent driver-load telemetry matched this file.'}
    }

    $path=[string]$Finding.Path
    $ciMatch=@($CodeIntegrityEvents|Where-Object{[string]$_.Message -like "*$path*" -or ([string]$_.Message -like "*$([IO.Path]::GetFileName($path))*")})
    if($ciMatch.Count -gt 0){
        return [pscustomobject]@{Status='Code Integrity event observed';Confidence='Medium';Reason='Code Integrity telemetry references this driver; inspect event IDs/messages for allow/block semantics.'}
    }

    if([bool]$Finding.MicrosoftBlocklistExact -and [bool]$Protection.VulnerableDriverBlocklistEnabled){
        return [pscustomobject]@{Status='Likely constrained by policy';Confidence='Medium';Reason='Exact Microsoft blocklist hash plus local vulnerable-driver blocklist enabled. No active load was observed.'}
    }

    if([bool]$Protection.HVCIRegistryEnabled -and [int]$AppControl.EnforcedCount -gt 0){
        return [pscustomobject]@{Status='Policy protections present';Confidence='Low';Reason='HVCI/App Control protections are active, but no exact policy decision for this driver was observed.'}
    }

    return [pscustomobject]@{Status='Unknown';Confidence='Low';Reason='No observed load or definitive policy decision was available.'}
}

Export-ModuleMember -Function *
