Set-StrictMode -Version 2.0

function ConvertTo-DRSUriComponent {
    param([string]$Value)
    return [System.Uri]::EscapeDataString([string]$Value)
}

function ConvertTo-DRSInvestigationHtml {
    param($Value)
    if($null -eq $Value){return ''}
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-DRSInvestigationProperty {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    $p=$Object.PSObject.Properties[$Name]
    if($null -eq $p){return $Default}
    return $p.Value
}

function Get-DRSCves {
    param($Finding)
    $out=New-Object System.Collections.Generic.List[string]
    foreach($raw in @(
        (Get-DRSInvestigationProperty $Finding 'CVEs' ''),
        (Get-DRSInvestigationProperty $Finding 'CVEList' @()),
        (Get-DRSInvestigationProperty $Finding 'ExploitIntelCves' @())
    )){
        $parts=if($raw -is [System.Collections.IEnumerable] -and $raw -isnot [string]){@($raw)}else{([string]$raw -split '[,;|\s]+')}
        foreach($piece in $parts){
            $v=([string]$piece).Trim().ToUpperInvariant()
            if($v -match '^CVE-\d{4}-\d{4,}$' -and -not $out.Contains($v)){$out.Add($v)}
        }
    }
    return $out.ToArray()
}

function Get-DRSMatchEvidence {
    param($Finding)
    $items=New-Object System.Collections.Generic.List[object]

    if(-not [string]::IsNullOrWhiteSpace([string]$Finding.LOLDriversEntryId)){
        $items.Add([pscustomobject]@{
            Type='Exact SHA256'
            Source='LOLDrivers'
            Confidence='Very High'
            Evidence=("Exact local SHA256 associated with LOLDrivers entry {0}" -f [string]$Finding.LOLDriversEntryId)
        })|Out-Null
    }
    if([bool]$Finding.MicrosoftBlocklistExact){
        $items.Add([pscustomobject]@{
            Type='Exact SHA256'
            Source='Microsoft vulnerable driver block rules'
            Confidence='Very High'
            Evidence='Exact SHA256 matched the locally loaded Microsoft blocklist policy.'
        })|Out-Null
    } elseif([bool]$Finding.MicrosoftVersionHint){
        $items.Add([pscustomobject]@{
            Type='Filename/version hint'
            Source='Microsoft vulnerable driver block rules'
            Confidence='Medium'
            Evidence='Filename/version policy hint matched. This is not an exact-hash confirmation.'
        })|Out-Null
    }
    if([string]$Finding.ThreatProfileConfidence -match '(?i)Exact'){
        $items.Add([pscustomobject]@{
            Type='Exact SHA256'
            Source='Bundled/curated BYOVD research profile'
            Confidence='High'
            Evidence=([string]$Finding.ThreatProfileProjects)
        })|Out-Null
    } elseif([string]$Finding.ThreatProfileConfidence -match '(?i)Heuristic'){
        $items.Add([pscustomobject]@{
            Type='Heuristic similarity'
            Source='Bundled/curated BYOVD research profile'
            Confidence='Low-Medium'
            Evidence=([string]$Finding.ThreatProfileProjects)
        })|Out-Null
    }
    foreach($x in @((Get-DRSInvestigationProperty $Finding 'ExploitIntelMatches' @()))){
        $confidence=if([bool]$x.SourceVerifiedFlag){'Source marks verified'}else{'Source-provided'}
        $items.Add([pscustomobject]@{
            Type='Affected-driver research mapping'
            Source='Bundled exploit-db.json'
            Confidence=$confidence
            Evidence=("CVE={0}; Type={1}; CVSS={2}; filename mapping matched; affected version/build not established by supplied database" -f [string]$x.CVE,[string]$x.Type,[string]$x.CVSS)
        })|Out-Null
    }

    if($items.Count -eq 0){
        $items.Add([pscustomobject]@{
            Type='Heuristic/local evidence'
            Source='DriverRiskScout'
            Confidence='Low'
            Evidence='No exact public-hash source was established by the current scan.'
        })|Out-Null
    }
    return $items.ToArray()
}

function Get-DRSSourceLinks {
    param($Finding)

    $links=New-Object System.Collections.Generic.List[object]
    $sha=[string]$Finding.SHA256
    $name=[string]$Finding.FileName
    $entry=[string]$Finding.LOLDriversEntryId
    $cves=@(Get-DRSCves $Finding)

    if(-not [string]::IsNullOrWhiteSpace($entry)){
        $links.Add([pscustomobject]@{
            Name='LOLDrivers'
            Kind='Threat intelligence'
            Trust='Driver-specific community intelligence'
            Url=("https://www.loldrivers.io/drivers/{0}/" -f (ConvertTo-DRSUriComponent $entry))
            Query='Exact LOLDrivers entry'
        })|Out-Null
    }

    if(-not [string]::IsNullOrWhiteSpace($sha)){
        $links.Add([pscustomobject]@{
            Name='GitHub - exact SHA256 search'
            Kind='Research / code search'
            Trust='Secondary research source'
            Url=("https://github.com/search?q={0}&type=code" -f (ConvertTo-DRSUriComponent ('"' + $sha + '"')))
            Query=$sha
        })|Out-Null
    }

    if(-not [string]::IsNullOrWhiteSpace($name)){
        $links.Add([pscustomobject]@{
            Name='GitHub - driver filename search'
            Kind='Research / code search'
            Trust='Secondary research source'
            Url=("https://github.com/search?q={0}&type=code" -f (ConvertTo-DRSUriComponent ('"' + $name + '"')))
            Query=$name
        })|Out-Null
        $links.Add([pscustomobject]@{
            Name='GitHub - repositories'
            Kind='Research repositories'
            Trust='Secondary research source'
            Url=("https://github.com/search?q={0}&type=repositories" -f (ConvertTo-DRSUriComponent $name))
            Query=$name
        })|Out-Null
    }

    foreach($cve in $cves){
        $q=ConvertTo-DRSUriComponent $cve
        $links.Add([pscustomobject]@{
            Name=("NVD - {0}" -f $cve)
            Kind='Vulnerability database'
            Trust='Authoritative enrichment'
            Url=("https://nvd.nist.gov/vuln/detail/{0}" -f $q)
            Query=$cve
        })|Out-Null
        $links.Add([pscustomobject]@{
            Name=("CVE.org - {0}" -f $cve)
            Kind='CVE record'
            Trust='Primary CVE record'
            Url=("https://www.cve.org/CVERecord?id={0}" -f $q)
            Query=$cve
        })|Out-Null
        $links.Add([pscustomobject]@{
            Name=("GitHub Advisory Database - {0}" -f $cve)
            Kind='Security advisory'
            Trust='Secondary advisory database'
            Url=("https://github.com/advisories?query={0}" -f $q)
            Query=$cve
        })|Out-Null
        $links.Add([pscustomobject]@{
            Name=("GitHub - {0} research" -f $cve)
            Kind='Research search'
            Trust='Secondary research source'
            Url=("https://github.com/search?q={0}&type=repositories" -f $q)
            Query=$cve
        })|Out-Null
    }

    foreach($x in @((Get-DRSInvestigationProperty $Finding 'ExploitIntelMatches' @()))){
        $url=[string]$x.Url
        if($url -match '^https?://'){
            $links.Add([pscustomobject]@{
                Name=$(if([string]$x.CVE){"Research reference - $([string]$x.CVE)"}else{'Research reference'})
                Kind=$(if([string]$x.Type){[string]$x.Type}else{'Exploit research'})
                Trust='User-supplied research URL; not independently verified by DriverRiskScout'
                Url=$url
                Query=([string]$x.CVE)
            })|Out-Null
        }
    }

    $links.Add([pscustomobject]@{
        Name='CISA Known Exploited Vulnerabilities'
        Kind='Exploited-in-the-wild catalog'
        Trust='Authoritative prioritization source'
        Url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
        Query=($cves -join ',')
    })|Out-Null

    $links.Add([pscustomobject]@{
        Name='Microsoft vulnerable driver block rules'
        Kind='Platform protection'
        Trust='Primary vendor/platform source'
        Url='https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules'
        Query=$name
    })|Out-Null

    # Preserve URLs supplied by upstream intelligence, normally vendor or research advisories.
    foreach($u in ([string]$Finding.AdvisoryResources -split '\s*\|\s*')){
        $url=$u.Trim()
        if($url -match '^https?://'){
            $host=''
            try{$host=([uri]$url).Host}catch{}
            $links.Add([pscustomobject]@{
                Name=$(if($host){("Advisory - " + $host)}else{'Advisory resource'})
                Kind='Upstream advisory'
                Trust=$(if($host -match 'microsoft|asus|intel|amd|nvidia|dell|hp|lenovo|cve\.org|nist\.gov|cisa\.gov'){'Primary/authoritative source'}else{'Referenced research/advisory'})
                Url=$url
                Query=$name
            })|Out-Null
        }
    }

    # Stable de-duplication by URL.
    $seen=@{}
    return @($links | Where-Object {
        $k=[string]$_.Url
        if($seen.ContainsKey($k)){$false}else{$seen[$k]=$true;$true}
    })
}

function Get-DRSSafeValidationCommands {
    param($Finding)

    $commands=New-Object System.Collections.Generic.List[object]
    $path=[string]$Finding.Path
    $pathPs=$path.Replace("'","''")
    $leaf=[string]$Finding.FileName
    $leafPs=$leaf.Replace("'","''")

    $commands.Add([pscustomobject]@{
        Title='Datei vorhanden?'
        Purpose='Verifiziert nur die lokale Existenz der bereits gefundenen Datei.'
        Command=("Test-Path -LiteralPath '{0}'" -f $pathPs)
    })|Out-Null

    $commands.Add([pscustomobject]@{
        Title='SHA256 unabhängig bestätigen'
        Purpose='Prüft, ob die aktuell vorhandene Datei noch exakt denselben Hash besitzt.'
        Command=("Get-FileHash -LiteralPath '{0}' -Algorithm SHA256 | Format-List *" -f $pathPs)
    })|Out-Null

    $commands.Add([pscustomobject]@{
        Title='Authenticode-Signatur prüfen'
        Purpose='Zeigt Signaturstatus, Signer und Zertifikatsinformationen.'
        Command=("Get-AuthenticodeSignature -LiteralPath '{0}' | Format-List *" -f $pathPs)
    })|Out-Null

    $commands.Add([pscustomobject]@{
        Title='Kernel-Service nach Dateiname suchen'
        Purpose='Read-only Abfrage; startet oder erstellt keinen Dienst.'
        Command=("Get-CimInstance Win32_SystemDriver | Where-Object {{ `$_.PathName -match [regex]::Escape('{0}') }} | Format-List Name,DisplayName,State,StartMode,PathName" -f $leafPs)
    })|Out-Null

    foreach($service in ([string]$Finding.DriverServices -split ',')){
        $svc=$service.Trim()
        if($svc -match '^[A-Za-z0-9_.-]{1,256}$'){
            $commands.Add([pscustomobject]@{
                Title=("Service-Status: {0}" -f $svc)
                Purpose='Service Control Manager read-only query.'
                Command=("sc.exe query ""{0}""" -f $svc)
            })|Out-Null
            $commands.Add([pscustomobject]@{
                Title=("Service-Konfiguration: {0}" -f $svc)
                Purpose='Zeigt Typ, Startmodus und Binary Path; verändert nichts.'
                Command=("sc.exe qc ""{0}""" -f $svc)
            })|Out-Null
        }
    }

    if(-not [string]::IsNullOrWhiteSpace([string]$Finding.PresentDevices)){
        $commands.Add([pscustomobject]@{
            Title='Vom Scan beobachtete Device-Namen'
            Purpose='Informationsausgabe aus dem Scan; keine IOCTL-Kommunikation.'
            Command=("Write-Output '{0}'" -f ([string]$Finding.PresentDevices).Replace("'","''"))
        })|Out-Null
    }

    return $commands.ToArray()
}

function Get-DRSInvestigationConclusion {
    param($Finding)
    if([string]$Finding.Classification -eq 'Known'){
        if([bool]$Finding.Running -and [int]$Finding.CurrentExploitabilityScore -ge 70){
            return 'Exact/known vulnerability evidence is present and the driver is active. Current exposure is high-priority; validate vendor remediation and low-privilege reachability without executing a PoC.'
        }
        if(-not [bool]$Finding.Running){
            return 'Known vulnerability evidence is present, but the driver is not currently running. Potential-if-loaded risk is tracked separately; current privilege escalation is not proven.'
        }
        return 'Known vulnerability evidence is present. Exploitability still depends on reachability, primitive, OS/policy context and the affected version/hash evidence.'
    }
    if([string]$Finding.Classification -eq 'Suspicious'){
        return 'Heuristic indicators are present, but no exact public vulnerability match was established. Treat this as a manual review lead, not a vulnerability confirmation.'
    }
    return 'No exact vulnerability evidence was established for this inventory item.'
}

function New-DRSInvestigationRecords {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),$Protection,$AppControl)

    foreach($f in @($Findings)){
        $match=@(Get-DRSMatchEvidence $f)
        $sources=@(Get-DRSSourceLinks $f)
        $commands=@(Get-DRSSafeValidationCommands $f)
        $cves=@(Get-DRSCves $f)

        [pscustomobject]@{
            FileName=[string]$f.FileName
            Path=[string]$f.Path
            SHA256=[string]$f.SHA256
            MatchEvidence=$match
            Sources=$sources
            SafeValidationCommands=$commands
            CVEList=$cves
            Conclusion=(Get-DRSInvestigationConclusion $f)
            SafetyNote='Read-only validation only. Do not load/start a known vulnerable driver or execute exploit/PoC code on production systems.'
        }
    }
}

function New-DRSInvestigationPages {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        [string]$Directory,
        [string]$ToolVersion,
        $Protection,
        $AppControl
    )

    if(-not (Test-Path $Directory)){New-Item -ItemType Directory $Directory -Force|Out-Null}

    foreach($f in @($Findings)){
        $hash=[string]$f.SHA256
        $short=$(if($hash.Length -ge 12){$hash.Substring(0,12)}else{$hash})
        $safeName=([regex]::Replace([string]$f.FileName,'[^A-Za-z0-9_.-]','_'))
        $fileName=("{0}-{1}.html" -f $safeName,$short)
        $relative=("investigations/{0}" -f $fileName)
        $out=Join-Path $Directory $fileName

        $evidenceRows=''
        foreach($e in @($f.MatchEvidence)){
            $evidenceRows+="<tr><td>$(ConvertTo-DRSInvestigationHtml $e.Type)</td><td>$(ConvertTo-DRSInvestigationHtml $e.Source)</td><td>$(ConvertTo-DRSInvestigationHtml $e.Confidence)</td><td>$(ConvertTo-DRSInvestigationHtml $e.Evidence)</td></tr>"
        }

        $sourceRows=''
        foreach($s in @($f.InvestigationSources)){
            $u=ConvertTo-DRSInvestigationHtml $s.Url
            $sourceRows+="<tr><td><a target='_blank' rel='noopener noreferrer' href='$u'>$(ConvertTo-DRSInvestigationHtml $s.Name)</a></td><td>$(ConvertTo-DRSInvestigationHtml $s.Kind)</td><td>$(ConvertTo-DRSInvestigationHtml $s.Trust)</td><td>$(ConvertTo-DRSInvestigationHtml $s.Query)</td></tr>"
        }

        $exploitRows=''
        foreach($x in @((Get-DRSInvestigationProperty $f 'ExploitIntelMatches' @()))){
            $u=ConvertTo-DRSInvestigationHtml $x.Url
            $link=$(if($u){"<a target='_blank' rel='noopener noreferrer' href='$u'>open research</a>"}else{''})
            $exploitRows+="<tr><td>$(ConvertTo-DRSInvestigationHtml $x.CVE)</td><td>$(ConvertTo-DRSInvestigationHtml $x.Type)</td><td>$(ConvertTo-DRSInvestigationHtml $x.CVSS)</td><td>$(ConvertTo-DRSInvestigationHtml $x.Description)</td><td>$($x.SourceVerifiedFlag)</td><td>$link</td></tr>"
        }

        $commandHtml=''
        foreach($c in @($f.SafeValidationCommands)){
            $commandHtml+="<section class='cmd'><h3>$(ConvertTo-DRSInvestigationHtml $c.Title)</h3><p>$(ConvertTo-DRSInvestigationHtml $c.Purpose)</p><pre>$(ConvertTo-DRSInvestigationHtml $c.Command)</pre></section>"
        }

        $html=@"
<!doctype html><html><head><meta charset="utf-8">
<title>DriverRiskScout $ToolVersion - $(ConvertTo-DRSInvestigationHtml $f.FileName)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:28px;background:#f4f6f9;color:#1f2937}
a{color:#175cd3}.muted{color:#667085}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:#fff;border-radius:10px;padding:15px 20px;box-shadow:0 1px 5px #0002;min-width:155px}
.card b{font-size:26px;display:block}.warnbox{background:#fff7ed;border:1px solid #fed7aa;padding:14px;border-radius:8px}
table{width:100%;border-collapse:collapse;background:#fff;margin:12px 0 28px}
th,td{padding:9px;border-bottom:1px solid #e5e7eb;text-align:left;font-size:13px;vertical-align:top}
th{background:#111827;color:white}.kv{display:grid;grid-template-columns:210px 1fr;gap:6px 16px;background:#fff;padding:16px;border-radius:8px}
pre{background:#111827;color:#f9fafb;padding:14px;border-radius:8px;overflow:auto;white-space:pre-wrap}
.cmd{background:#fff;padding:14px 16px;margin:12px 0;border-radius:8px}.small{font-size:12px;word-break:break-word}
</style></head><body>
<p><a href="../DriverRiskScout-v2-report.html">← Zurück zum Host-Report</a></p>
<h1>Vulnerability Investigation: $(ConvertTo-DRSInvestigationHtml $f.FileName)</h1>
<p class="muted">DriverRiskScout $ToolVersion — evidence-driven, read-only investigation</p>

<div class="cards">
<div class="card"><b>$($f.CurrentExploitabilityScore)</b>Current exploitability<br>$(ConvertTo-DRSInvestigationHtml $f.CurrentExploitabilityLevel)</div>
<div class="card"><b>$($f.PotentialIfLoadedScore)</b>Potential if loaded<br>$(ConvertTo-DRSInvestigationHtml $f.PotentialIfLoadedLevel)</div>
<div class="card"><b>$($f.PrivilegeEscalationScore)</b>Privilege escalation score</div>
<div class="card"><b>$(ConvertTo-DRSInvestigationHtml $f.VulnerabilityConfidence)</b>Vulnerability confidence</div>
<div class="card"><b>$((Get-DRSInvestigationProperty $f 'ResearchMaturityScore' 0))</b>Research maturity</div>
<div class="card"><b>$(@((Get-DRSInvestigationProperty $f 'ExploitIntelReferences' @())).Count)</b>Public research refs</div>
</div>

<div class="warnbox"><b>Safety boundary:</b> $(ConvertTo-DRSInvestigationHtml $f.InvestigationSafetyNote)</div>

<h2>Local evidence</h2>
<div class="kv">
<div>Path</div><div class="small">$(ConvertTo-DRSInvestigationHtml $f.Path)</div>
<div>SHA256</div><div class="small"><code>$(ConvertTo-DRSInvestigationHtml $f.SHA256)</code></div>
<div>Vendor / Version</div><div>$(ConvertTo-DRSInvestigationHtml $f.Company) / $(ConvertTo-DRSInvestigationHtml $f.FileVersion)</div>
<div>Signature</div><div>$(ConvertTo-DRSInvestigationHtml $f.SignatureStatus) — $(ConvertTo-DRSInvestigationHtml $f.Signer)</div>
<div>State / Running</div><div>$(ConvertTo-DRSInvestigationHtml $f.State) / $($f.Running)</div>
<div>Driver service(s)</div><div>$(ConvertTo-DRSInvestigationHtml $f.DriverServices)</div>
<div>Reachability</div><div>$(ConvertTo-DRSInvestigationHtml $f.Reachability) — low privilege: $(ConvertTo-DRSInvestigationHtml $f.LowPrivilegeAccess)</div>
<div>Device names</div><div>$(ConvertTo-DRSInvestigationHtml $f.PresentDevices)</div>
<div>Broad device ACL</div><div>$($f.BroadDeviceAcl)</div>
<div>Primitive</div><div>$(ConvertTo-DRSInvestigationHtml $f.Primitive)</div>
<div>Privilege assessment</div><div>$(ConvertTo-DRSInvestigationHtml $f.PrivilegeEscalationAssessment)</div>
<div>CVE(s)</div><div>$(ConvertTo-DRSInvestigationHtml ((@(Get-DRSCves $f)) -join ', '))</div>
<div>Exploit intel types</div><div>$(ConvertTo-DRSInvestigationHtml ((@((Get-DRSInvestigationProperty $f 'ExploitIntelTypes' @()))) -join ', '))</div>
<div>Exploit intel max CVSS</div><div>$((Get-DRSInvestigationProperty $f 'ExploitIntelMaxCVSS' 0))</div>
<div>Research maturity</div><div>$((Get-DRSInvestigationProperty $f 'ResearchMaturityScore' 0)) / 100</div>
<div>HVCI</div><div>$($Protection.HVCIRegistryEnabled)</div>
<div>Vulnerable-driver blocklist</div><div>$($Protection.VulnerableDriverBlocklistEnabled)</div>
<div>App Control policies / enforced</div><div>$($AppControl.PolicyCount) / $($AppControl.EnforcedCount)</div>
</div>

<h2>Evidence chain</h2>
<table><tr><th>Match type</th><th>Source</th><th>Confidence</th><th>Evidence</th></tr>$evidenceRows</table>

<h2>Bundled exploit intelligence</h2>
<p class="muted">These records come from the supplied exploit-db.json. The source's Verified flag is displayed as source metadata; DriverRiskScout does not independently validate or execute the referenced PoC.</p>
<table><tr><th>CVE</th><th>Type</th><th>CVSS</th><th>Description</th><th>Source Verified flag</th><th>Reference</th></tr>$exploitRows</table>

<h2>External sources</h2>
<p class="muted">GitHub results are research leads. A repository or PoC mention does not itself prove that this endpoint is exploitable.</p>
<table><tr><th>Source</th><th>Type</th><th>Trust / purpose</th><th>Query</th></tr>$sourceRows</table>

<h2>Lab validation telemetry</h2>
<div class="kv">
<div>Validation readiness</div><div>$($f.LabValidationReadinessScore) / 100</div>
<div>Runtime status</div><div>$(ConvertTo-DRSInvestigationHtml $f.RuntimeStatus)</div>
<div>Registered service state</div><div>$(ConvertTo-DRSInvestigationHtml $f.RegisteredServiceState)</div>
<div>Code Integrity matches</div><div>$($f.MatchingCodeIntegrityEvents)</div>
<div>Driver install/service matches</div><div>$($f.MatchingDriverInstallEvents)</div>
<div>Sysmon driver-load matches</div><div>$($f.MatchingSysmonDriverLoadEvents)</div>
<div>Block evidence</div><div>$(ConvertTo-DRSInvestigationHtml $f.BlockEvidence) ($(ConvertTo-DRSInvestigationHtml $f.BlockEvidenceConfidence))</div>
</div>
<p class="muted">$(ConvertTo-DRSInvestigationHtml $f.SafeConclusion)</p>

<h2>Assessment</h2>
<p>$(ConvertTo-DRSInvestigationHtml $f.InvestigationConclusion)</p>
<p><b>Why:</b> $(ConvertTo-DRSInvestigationHtml $f.ExploitabilityWhy)</p>
<p><b>Recommended action:</b> $(ConvertTo-DRSInvestigationHtml $f.RecommendedAction)</p>

<h2>Safe validation commands</h2>
<p class="muted">Read-only commands only. They do not create/start a driver service and do not send IOCTLs.</p>
$commandHtml

</body></html>
"@
        Set-Content -LiteralPath $out -Value $html -Encoding UTF8
        $f|Add-Member -NotePropertyName InvestigationPage -NotePropertyValue $relative -Force
    }
}

Export-ModuleMember -Function *
