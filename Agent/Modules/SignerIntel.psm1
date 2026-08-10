Set-StrictMode -Version 2.0

function Get-DRSSignerProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSSignerIntelligence {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),[AllowNull()][AllowEmptyCollection()][array]$LatestBlockMatches=@())
    $latestSet=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach($m in @($LatestBlockMatches)){if($m.SHA256){[void]$latestSet.Add([string]$m.SHA256)}}
    $groups=@{}
    foreach($i in @($Inventory)){
        $thumb=[string](Get-DRSSignerProp $i 'CertificateThumbprint' '')
        $subject=[string](Get-DRSSignerProp $i 'Signer' '')
        $key=$(if($thumb){$thumb.ToLowerInvariant()}elseif($subject){$subject.ToLowerInvariant()}else{'<unsigned-or-unknown>'})
        if(-not $groups.ContainsKey($key)){$groups[$key]=[System.Collections.Generic.List[object]]::new()}
        $groups[$key].Add($i)|Out-Null
    }
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($key in $groups.Keys){
        $items=@($groups[$key]);$sample=$items[0]
        $known=@($items|Where-Object{[string](Get-DRSSignerProp $_ 'LolDriversExact' 'False') -match 'True|1'}).Count
        $coreBlocked=@($items|Where-Object{[string](Get-DRSSignerProp $_ 'MicrosoftBlocklistExact' 'False') -match 'True|1'}).Count
        $latestBlocked=@($items|Where-Object{$latestSet.Contains([string](Get-DRSSignerProp $_ 'SHA256' ''))}).Count
        $invalid=@($items|Where-Object{[string](Get-DRSSignerProp $_ 'SignatureStatus' '') -notmatch '^(Valid|UnknownError)$' }).Count
        $running=@($items|Where-Object{[string](Get-DRSSignerProp $_ 'Running' 'False') -match 'True|1'}).Count
        $score=[Math]::Min(100,($known*25)+($latestBlocked*20)+($coreBlocked*15)+([Math]::Min(20,$invalid*5)))
        $risk=$(if($score -ge 60){'High'}elseif($score -ge 25){'Elevated'}elseif($invalid -gt 0){'Review'}else{'Normal'})
        $rows.Add([pscustomobject]@{
            Signer=[string](Get-DRSSignerProp $sample 'Signer' '')
            Thumbprint=[string](Get-DRSSignerProp $sample 'CertificateThumbprint' '')
            Issuer=[string](Get-DRSSignerProp $sample 'CertificateIssuer' '')
            CertificateNotBefore=[string](Get-DRSSignerProp $sample 'CertificateNotBefore' '')
            CertificateNotAfter=[string](Get-DRSSignerProp $sample 'CertificateNotAfter' '')
            Drivers=$items.Count
            UniqueHashes=@($items|ForEach-Object{[string](Get-DRSSignerProp $_ 'SHA256' '')}|Where-Object{$_}|Sort-Object -Unique).Count
            RunningDrivers=$running
            LolDriversKnown=$known
            CoreMicrosoftBlocked=$coreBlocked
            LatestMicrosoftBlocked=$latestBlocked
            InvalidOrUntrustedSignatures=$invalid
            LocalSignerRiskScore=$score
            LocalSignerRisk=$risk
            Evidence='Local correlation only; this is not a global certificate reputation verdict.'
        })|Out-Null
    }
    return @($rows|Sort-Object -Property @{Expression='LocalSignerRiskScore';Descending=$true},@{Expression='Drivers';Descending=$true})
}

function Add-DRSSignerContextToFindings {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),[AllowNull()][AllowEmptyCollection()][array]$SignerIntel=@())
    $byThumb=@{};$bySigner=@{}
    foreach($s in @($SignerIntel)){
        if($s.Thumbprint){$byThumb[[string]$s.Thumbprint]=$s}
        if($s.Signer){$bySigner[[string]$s.Signer]=$s}
    }
    foreach($f in @($Findings)){
        $ctx=$null
        try{if($f.CertificateThumbprint -and $byThumb.ContainsKey([string]$f.CertificateThumbprint)){$ctx=$byThumb[[string]$f.CertificateThumbprint]}}catch{}
        if(-not $ctx){try{if($f.Signer -and $bySigner.ContainsKey([string]$f.Signer)){$ctx=$bySigner[[string]$f.Signer]}}catch{}}
        if($ctx){
            $f|Add-Member -NotePropertyName SignerPeerDrivers -NotePropertyValue ([int]$ctx.Drivers) -Force
            $f|Add-Member -NotePropertyName SignerKnownVulnerablePeers -NotePropertyValue ([int]$ctx.LolDriversKnown) -Force
            $f|Add-Member -NotePropertyName SignerLatestBlockedPeers -NotePropertyValue ([int]$ctx.LatestMicrosoftBlocked) -Force
            $f|Add-Member -NotePropertyName LocalSignerRisk -NotePropertyValue ([string]$ctx.LocalSignerRisk) -Force
            $f|Add-Member -NotePropertyName LocalSignerRiskScore -NotePropertyValue ([int]$ctx.LocalSignerRiskScore) -Force
        } else {
            $f|Add-Member -NotePropertyName SignerPeerDrivers -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName SignerKnownVulnerablePeers -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName SignerLatestBlockedPeers -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName LocalSignerRisk -NotePropertyValue 'Unknown' -Force
            $f|Add-Member -NotePropertyName LocalSignerRiskScore -NotePropertyValue 0 -Force
        }
        $f
    }
}

Export-ModuleMember -Function *
