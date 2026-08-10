Set-StrictMode -Version 2.0

function ConvertTo-DRSYamlScalar {
    param($Value)
    $s=[string]$Value
    return "'" + ($s -replace "'","''") + "'"
}

function Get-DRSSigmaProperty {
    param($Object,[string]$Name,$Default=$null)
    $p=$Object.PSObject.Properties[$Name]
    if($null -eq $p){return $Default}
    return $p.Value
}

function New-DRSSigmaRules {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        [Parameter(Mandatory)][string]$OutputDirectory,
        [string]$ToolVersion='unknown'
    )

    $dir=Join-Path $OutputDirectory 'sigma-rules'
    New-Item -ItemType Directory -Path $dir -Force|Out-Null
    $generated=[System.Collections.Generic.List[object]]::new()

    foreach($f in @($Findings|Where-Object {
        $_.Classification -eq 'Known' -or $_.Priority -in @('High','Critical') -or [int](Get-DRSSigmaProperty $_ 'ExploitIntelMatchCount' 0) -gt 0
    })){
        $driver=[string]$f.FileName
        if([string]::IsNullOrWhiteSpace($driver)){continue}
        $hash=[string]$f.SHA256
        $short=if($hash.Length -ge 16){$hash.Substring(0,16)}else{([guid]::NewGuid().ToString('N').Substring(0,16))}
        $base=[regex]::Replace([IO.Path]::GetFileNameWithoutExtension($driver),'[^A-Za-z0-9_.-]','_')
        $path=Join-Path $dir "$base-$short.yml"

        $refs=[System.Collections.Generic.List[string]]::new()
        foreach($cve in @((Get-DRSSigmaProperty $f 'ExploitIntelCves' @()))){
            if($cve){$refs.Add("https://nvd.nist.gov/vuln/detail/$cve")|Out-Null}
        }
        foreach($u in @((Get-DRSSigmaProperty $f 'ExploitIntelReferences' @()))){
            if($u -match '^https?://' -and -not $refs.Contains($u)){$refs.Add($u)|Out-Null}
        }
        if($refs.Count -eq 0){$refs.Add('https://www.loldrivers.io/')|Out-Null}

        $selectionHash=''
        $condition='selection_name'
        if($hash -match '^[A-Fa-f0-9]{64}$'){
            $selectionHash=@"
  selection_hash:
    Hashes|contains: $(ConvertTo-DRSYamlScalar ("SHA256=" + $hash.ToUpperInvariant()))
"@
            $condition='selection_name and selection_hash'
        }

        $refYaml=($refs|ForEach-Object{"  - " + (ConvertTo-DRSYamlScalar $_)}) -join "`n"
        $title="DriverRiskScout - Driver Load - $driver"
        $yaml=@"
title: $(ConvertTo-DRSYamlScalar $title)
id: $([guid]::NewGuid())
status: experimental
description: $(ConvertTo-DRSYamlScalar ("Detects a Sysmon driver-load event for a DriverRiskScout-prioritized driver. Current classification: " + [string]$f.Classification))
references:
$refYaml
author: $(ConvertTo-DRSYamlScalar ("DriverRiskScout " + $ToolVersion))
date: $(Get-Date -Format 'yyyy-MM-dd')
tags:
  - attack.privilege-escalation
  - attack.t1068
logsource:
  product: windows
  service: sysmon
detection:
  selection_name:
    EventID: 6
    ImageLoaded|endswith: $(ConvertTo-DRSYamlScalar ("\" + $driver))
$selectionHash
  condition: $condition
falsepositives:
  - Legitimate vendor software or driver installation
level: $(if($f.Priority -eq 'Critical'){'critical'}elseif($f.Priority -eq 'High'){'high'}else{'medium'})
"@
        Set-Content -LiteralPath $path -Value $yaml -Encoding UTF8
        $generated.Add([pscustomobject]@{Name=[IO.Path]::GetFileName($path);Path=$path;Driver=$driver;SHA256=$hash})|Out-Null
    }

    [pscustomobject]@{
        RulesGenerated=$generated.Count
        OutputDirectory=$dir
        Rules=$generated.ToArray()
    }
}

Export-ModuleMember -Function *
