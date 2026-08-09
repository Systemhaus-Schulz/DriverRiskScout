Set-StrictMode -Version 2.0

function ConvertTo-DRSHtml {
    param($x)
    if($null -eq $x){return ''}
    return [System.Net.WebUtility]::HtmlEncode([string]$x)
}

function New-DRSV2HtmlReport {
    param($Report,[string]$Path)
    $spRows=''
    foreach($p in @($Report.security_products.products|Where-Object Active)){
        $spRows+="<tr><td>$(ConvertTo-DRSHtml $p.Product)</td><td>$($p.Confidence)</td><td>$($p.Active)</td><td>$(ConvertTo-DRSHtml $p.Evidence)</td></tr>"
    }
    $fRows=''
    foreach($f in @($Report.findings|Sort-Object RemediationScore -Descending)){
        $driverCell=ConvertTo-DRSHtml $f.FileName
        if(-not [string]::IsNullOrWhiteSpace([string]$f.InvestigationPage)){
            $href=ConvertTo-DRSHtml $f.InvestigationPage
            $driverCell="<a href='$href'>$driverCell</a>"
        }
        $fRows+="<tr><td>$(ConvertTo-DRSHtml $f.Priority)</td><td>$($f.RemediationScore)</td><td>$driverCell</td><td>$(ConvertTo-DRSHtml $f.Classification)</td><td>$($f.Running)</td><td><b>$($f.CurrentExploitabilityScore)</b><br>$(ConvertTo-DRSHtml $f.CurrentExploitabilityLevel)</td><td>$($f.PotentialIfLoadedScore)<br>$(ConvertTo-DRSHtml $f.PotentialIfLoadedLevel)</td><td>$($f.PrivilegeEscalationScore)</td><td>$($f.ResearchMaturityScore)</td><td>$($f.ExploitIntelMatchCount)</td><td>$($f.ExploitIntelMaxCVSS)</td><td>$($f.HasPublicPoCReference)</td><td>$(ConvertTo-DRSHtml $f.Reachability)</td><td>$(ConvertTo-DRSHtml $f.Primitive)</td><td class='small'>$(ConvertTo-DRSHtml $f.PrivilegeEscalationAssessment)</td><td>$(ConvertTo-DRSHtml $f.PolicyAssessment)</td><td class='small'>$(ConvertTo-DRSHtml $f.ExploitabilityWhy)</td></tr>"
    }
    $leadRows=''
    foreach($l in @($Report.exploit_intel.inventory_leads|Select-Object -First 100)){
        $leadRows+="<tr><td>$(ConvertTo-DRSHtml $l.FileName)</td><td>$(ConvertTo-DRSHtml $l.FileVersion)</td><td>$(ConvertTo-DRSHtml $l.CVE)</td><td>$(ConvertTo-DRSHtml $l.Type)</td><td>$(ConvertTo-DRSHtml $l.CVSS)</td><td class='small'>$(ConvertTo-DRSHtml $l.Applicability)</td></tr>"
    }
    $pcRows=''
    foreach($c in @($Report.changes.protection_changes)){
        $pcRows+="<tr><td>$(ConvertTo-DRSHtml $c.Protection)</td><td>$(ConvertTo-DRSHtml $c.Old)</td><td>$(ConvertTo-DRSHtml $c.New)</td><td>$(ConvertTo-DRSHtml $c.Severity)</td></tr>"
    }
    $dcRows=''
    foreach($c in @($Report.changes.driver_changes|Select-Object -First 200)){
        $dcRows+="<tr><td>$(ConvertTo-DRSHtml $c.Type)</td><td>$(ConvertTo-DRSHtml $c.Path)</td><td class='small'>$(ConvertTo-DRSHtml $c.Old)</td><td class='small'>$(ConvertTo-DRSHtml $c.New)</td></tr>"
    }
    $html=@"
<!doctype html><html><head><meta charset="utf-8"><title>DriverRiskScout $($Report.tool.version)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:28px;background:#f4f6f9;color:#1d2733}
h1,h2{margin-bottom:8px}.muted{color:#667085}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:white;border-radius:10px;padding:16px 20px;box-shadow:0 1px 5px #0002;min-width:145px}
.big{font-size:28px;font-weight:700}table{width:100%;border-collapse:collapse;background:white;margin:12px 0 28px}
th,td{padding:9px;border-bottom:1px solid #e5e7eb;text-align:left;font-size:13px;vertical-align:top}
th{background:#111827;color:white;position:sticky;top:0}.small{font-size:11px;max-width:430px;word-break:break-word}
.ok{color:#087f5b}.warn{color:#b54708}.bad{color:#b42318}
</style></head><body>
<h1>DriverRiskScout $($Report.tool.version)</h1>
<p class="muted">Central-ready defensive Windows kernel-driver exposure assessment</p>
<h2>Host</h2>
<p><b>$(ConvertTo-DRSHtml $Report.host.computer_name)</b> — $(ConvertTo-DRSHtml $Report.host.os_caption) build $(ConvertTo-DRSHtml $Report.host.build_number) — Scan ID $(ConvertTo-DRSHtml $Report.scan_id)</p>
<div class="cards">
<div class="card"><div class="big">$($Report.statistics.critical)</div>Critical</div>
<div class="card"><div class="big">$($Report.statistics.high)</div>High</div>
<div class="card"><div class="big">$($Report.statistics.medium)</div>Medium</div>
<div class="card"><div class="big">$($Report.statistics.known)</div>Known</div>
<div class="card"><div class="big">$($Report.statistics.files)</div>Driver files</div>
<div class="card"><div class="big">$(@($Report.security_products.products|Where-Object Active).Count)</div>Active security products</div>
<div class="card"><div class="big">$($Report.statistics.exploit_intel_matches)</div>Exploit-intel matches</div>
<div class="card"><div class="big">$($Report.statistics.public_poc_references)</div>Public PoC refs</div>
<div class="card"><div class="big">$($Report.statistics.exploit_intel_inventory_leads)</div>Research leads</div>
<div class="card"><div class="big">$(if($Report.sigma_rules){$Report.sigma_rules.generated}else{0})</div>Sigma rules</div>
</div>
<h2>Protection posture</h2>
<p>HVCI: <b>$($Report.protection.HVCIRegistryEnabled)</b> &nbsp; VBS: <b>$(ConvertTo-DRSHtml $Report.protection.VBSRuntimeStatus)</b> &nbsp; Driver blocklist: <b>$($Report.protection.VulnerableDriverBlocklistEnabled)</b> &nbsp; Secure Boot: <b>$(ConvertTo-DRSHtml $Report.protection.SecureBoot)</b></p>
<p>App Control source: <b>$(ConvertTo-DRSHtml $Report.app_control.source)</b> &nbsp; Policies discovered: <b>$($Report.app_control.policy_count)</b> &nbsp; Enforced: <b>$($Report.app_control.enforced_count)</b></p>
<h2>Active security products</h2><table><tr><th>Product</th><th>Confidence</th><th>Active</th><th>Evidence</th></tr>$spRows</table>
<h2>Prioritized findings & exploitability</h2>
<p class="muted">Click a driver name to open its Vulnerability Investigation page with exact match evidence, external sources (including GitHub searches), safe validation commands, exploitability/PrivEsc scoring and remediation context. Scores do not prove exploit success.</p>
<table><tr><th>Priority</th><th>Remediation</th><th>Driver</th><th>Class</th><th>Running</th><th>Current exploitability</th><th>Potential if loaded</th><th>PrivEsc</th><th>Research</th><th>Intel matches</th><th>Max CVSS</th><th>Public PoC ref</th><th>Reachability</th><th>Primitive</th><th>Privilege assessment</th><th>Policy</th><th>Why</th></tr>$fRows</table>
<h2>Inventory research leads</h2>
<p class="muted">Filename/CVE mappings from the supplied research database. These rows do not prove that the installed version/build is vulnerable.</p>
<table><tr><th>Driver</th><th>Version</th><th>CVE</th><th>Research type</th><th>CVSS</th><th>Applicability</th></tr>$leadRows</table>
<h2>Protection changes</h2><table><tr><th>Protection</th><th>Old</th><th>New</th><th>Severity</th></tr>$pcRows</table>
<h2>Driver changes</h2><table><tr><th>Type</th><th>Path</th><th>Old</th><th>New</th></tr>$dcRows</table>
<p class="muted">Scores are remediation/exposure priorities. Static import, device and IOCTL observations are heuristics and are not proof of exploitability.</p>
</body></html>
"@
    Set-Content $Path $html -Encoding UTF8
}

Export-ModuleMember -Function *
