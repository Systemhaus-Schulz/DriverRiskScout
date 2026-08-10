Set-StrictMode -Version 2.0

function Get-DRSGraphProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSEvidenceGraph {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),[AllowNull()][AllowEmptyCollection()][array]$Timeline=@())
    $graphs=[System.Collections.Generic.List[object]]::new()
    foreach($f in @($Findings)){
        $nodes=[System.Collections.Generic.List[object]]::new()
        $edges=[System.Collections.Generic.List[object]]::new()
        $root="driver:$([string](Get-DRSGraphProp $f 'SHA256' ''))"
        $nodes.Add([pscustomobject]@{Id=$root;Type='Driver';Label=[string](Get-DRSGraphProp $f 'FileName' '');Evidence=[string](Get-DRSGraphProp $f 'Path' '')})|Out-Null
        if((Get-DRSGraphProp $f 'SHA256' '')){$nodes.Add([pscustomobject]@{Id="hash:$((Get-DRSGraphProp $f 'SHA256' ''))";Type='Hash';Label='SHA256';Evidence=[string](Get-DRSGraphProp $f 'SHA256' '')})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To="hash:$((Get-DRSGraphProp $f 'SHA256' ''))";Relation='has hash'})|Out-Null}
        foreach($cve in @((Get-DRSGraphProp $f 'CVEList' @()))){
            if(-not $cve){continue};$id="cve:$cve";$nodes.Add([pscustomobject]@{Id=$id;Type='CVE';Label=$cve;Evidence='Associated vulnerability intelligence'})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='associated with'})|Out-Null
        }
        if((Get-DRSGraphProp $f 'LOLDriversEntryId' '')){$id="source:loldrivers:$((Get-DRSGraphProp $f 'LOLDriversEntryId' ''))";$nodes.Add([pscustomobject]@{Id=$id;Type='Source';Label='LOLDrivers exact';Evidence=[string](Get-DRSGraphProp $f 'LOLDriversEntryId' '')})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='exact public intelligence'})|Out-Null}
        if([bool](Get-DRSGraphProp $f 'MicrosoftBlocklistExact' $false)){$id='source:msblock';$nodes.Add([pscustomobject]@{Id=$id;Type='Source';Label='Microsoft blocklist';Evidence='Exact hash'})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='blocked by'})|Out-Null}
        if([bool](Get-DRSGraphProp $f 'CisaKevLive' $false)){$id='source:cisa-kev';$nodes.Add([pscustomobject]@{Id=$id;Type='Source';Label='CISA KEV';Evidence=(@((Get-DRSGraphProp $f 'CisaKevCves' @())) -join ', ')})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='known exploited CVE'})|Out-Null}
        if((Get-DRSGraphProp $f 'Signer' '')){$id="signer:$([string](Get-DRSGraphProp $f 'Signer' '') -replace '\s','_')";$nodes.Add([pscustomobject]@{Id=$id;Type='Signer';Label=[string](Get-DRSGraphProp $f 'Signer' '');Evidence="Local signer risk: $([string](Get-DRSGraphProp $f 'LocalSignerRisk' 'Unknown'))"})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='signed by'})|Out-Null}
        if((Get-DRSGraphProp $f 'DriverServices' '')){foreach($svc in ([string](Get-DRSGraphProp $f 'DriverServices' '') -split ',')){if(-not $svc){continue};$id="service:$svc";$nodes.Add([pscustomobject]@{Id=$id;Type='Service';Label=$svc;Evidence=$(if((Get-DRSGraphProp $f 'Running' $false)){'Running'}else{'Registered'})})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='service'})|Out-Null}}
        $tm=@($Timeline|Where-Object {([string]$_.SHA256 -and [string]$_.SHA256 -eq [string](Get-DRSGraphProp $f 'SHA256' '')) -or ([string]$_.Driver -and [IO.Path]::GetFileName([string]$_.Driver) -ieq [string](Get-DRSGraphProp $f 'FileName' ''))})
        foreach($e in @($tm|Select-Object -First 10)){
            $id="event:$([guid]::NewGuid().ToString('N'))";$nodes.Add([pscustomobject]@{Id=$id;Type='Telemetry';Label=[string]$e.Type;Evidence="$([string]$e.Time) $([string]$e.EventId)"})|Out-Null;$edges.Add([pscustomobject]@{From=$root;To=$id;Relation='observed in telemetry'})|Out-Null
        }
        $graphs.Add([pscustomobject]@{Driver=[string](Get-DRSGraphProp $f 'FileName' '');Path=[string](Get-DRSGraphProp $f 'Path' '');SHA256=[string](Get-DRSGraphProp $f 'SHA256' '');Nodes=$nodes.ToArray();Edges=$edges.ToArray()})|Out-Null
    }
    return $graphs.ToArray()
}

Export-ModuleMember -Function *
