Set-StrictMode -Version 2.0

function Get-DRSPolicyProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSPolicySimulation {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),
        $Protection,$AppControl,$BlocklistCoverage
    )
    $latestBySha=@{}
    foreach($m in @($BlocklistCoverage.Matches)){
        $latestBySha[([string]$m.SHA256).ToLowerInvariant()]=$m
    }
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($i in @($Inventory)){
        $sha=([string](Get-DRSPolicyProp $i 'SHA256' '')).ToLowerInvariant()
        $latest=$latestBySha.ContainsKey($sha)
        $core=[bool]([string](Get-DRSPolicyProp $i 'MicrosoftBlocklistExact' 'False') -match 'True|1')
        $running=[bool]([string](Get-DRSPolicyProp $i 'Running' 'False') -match 'True|1')
        $blockEnabled=[bool](Get-DRSPolicyProp $Protection 'VulnerableDriverBlocklistEnabled' $false)
        $hvci=[bool](Get-DRSPolicyProp $Protection 'HVCIRegistryEnabled' $false)
        $enforced=0
        try{$enforced=[int]$AppControl.EnforcedCount}catch{}
        $latestDecision=$(if($latest){'Would block by latest recommended exact-hash rule'}else{'No latest exact-hash block rule observed'})
        $currentCoverage=$(if($core){'Exact current-source blocklist match'}elseif($latest){'Coverage gap candidate'}else{'No exact blocklist match'})
        $protection=$(if($blockEnabled){'Vulnerable-driver blocklist enabled'}elseif($hvci -or $enforced -gt 0){'Kernel policy protections present; exact blocklist enforcement not proven'}else{'No blocklist enforcement confirmed'})
        $rows.Add([pscustomobject]@{
            FileName=[string](Get-DRSPolicyProp $i 'FileName' '')
            Path=[string](Get-DRSPolicyProp $i 'Path' '')
            SHA256=$sha
            FileVersion=[string](Get-DRSPolicyProp $i 'FileVersion' '')
            Running=$running
            LatestRecommendedBlock=$latest
            CurrentCoreBlocklistExact=$core
            VulnerableDriverBlocklistEnabled=$blockEnabled
            HVCIEnabled=$hvci
            AppControlEnforcedPolicies=$enforced
            LatestRecommendedDecision=$latestDecision
            CurrentObservedCoverage=$currentCoverage
            CurrentProtection=$protection
            PolicyGap=($latest -and -not $core)
            Risk=$(if($latest -and $running){'High'}elseif($latest){'Medium'}else{'Informational'})
            Confidence=$(if($latest){'High'}else{'Medium'})
            Note='Read-only simulation only. No App Control or Windows security policy is modified.'
        })|Out-Null
    }
    return $rows.ToArray()
}

Export-ModuleMember -Function *
