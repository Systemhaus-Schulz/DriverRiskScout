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
        $fRows+="<tr><td>$(ConvertTo-DRSHtml $f.Priority)</td><td>$($f.RemediationScore)</td><td>$driverCell</td><td>$(ConvertTo-DRSHtml $f.PackagePublishedName)<br><span class='small'>$(ConvertTo-DRSHtml $f.PackageTrustStatus)</span></td><td>$($f.HardwareExposureScore)<br>$(ConvertTo-DRSHtml $f.HardwareExposureLevel)</td><td>$(ConvertTo-DRSHtml $f.Classification)</td><td>$($f.Running)</td><td><b>$($f.CurrentExploitabilityScore)</b><br>$(ConvertTo-DRSHtml $f.CurrentExploitabilityLevel)</td><td>$($f.PotentialIfLoadedScore)<br>$(ConvertTo-DRSHtml $f.PotentialIfLoadedLevel)</td><td>$($f.PrivilegeEscalationScore)</td><td>$($f.ResearchMaturityScore)</td><td>$($f.ExploitIntelMatchCount)</td><td>$($f.ExploitIntelMaxCVSS)</td><td>$($f.HasPublicPoCReference)</td><td>$(ConvertTo-DRSHtml $f.Reachability)</td><td>$(ConvertTo-DRSHtml $f.Primitive)</td><td class='small'>$(ConvertTo-DRSHtml $f.PrivilegeEscalationAssessment)</td><td>$(ConvertTo-DRSHtml $f.PolicyAssessment)</td><td class='small'>$(ConvertTo-DRSHtml $f.ExploitabilityWhy)</td></tr>"
    }
    $leadRows=''
    foreach($l in @($Report.exploit_intel.inventory_leads|Select-Object -First 200)){
        $status=[string]$l.ApplicabilityStatus
        $class=$(if($status -eq 'Confirmed' -or $status -eq 'Affected'){'bad'}elseif($status -eq 'StaleMapping'){'warn'}elseif($status -eq 'NotAffected'){'ok'}else{'warn'})
        $leadRows+="<tr><td>$(ConvertTo-DRSHtml $l.FileName)</td><td>$(ConvertTo-DRSHtml $l.FileVersion)</td><td>$(ConvertTo-DRSHtml $l.CVE)</td><td class='$class'><b>$(ConvertTo-DRSHtml $status)</b></td><td>$(ConvertTo-DRSHtml $l.ApplicabilityConfidence)</td><td>$(ConvertTo-DRSHtml $l.CurrentOS)</td><td>$(ConvertTo-DRSHtml $l.CurrentBuild)</td><td class='small'>$(ConvertTo-DRSHtml $l.AffectedRange)</td><td>$(ConvertTo-DRSHtml $l.CVSS)</td><td>$($l.CisaKev)</td><td class='small'>$(ConvertTo-DRSHtml $l.ApplicabilityReason)</td></tr>"
    }
    $pcRows=''
    foreach($c in @($Report.changes.protection_changes)){
        $pcRows+="<tr><td>$(ConvertTo-DRSHtml $c.Protection)</td><td>$(ConvertTo-DRSHtml $c.Old)</td><td>$(ConvertTo-DRSHtml $c.New)</td><td>$(ConvertTo-DRSHtml $c.Severity)</td></tr>"
    }
    $dcRows=''
    foreach($c in @($Report.changes.driver_changes|Select-Object -First 200)){
        $dcRows+="<tr><td>$(ConvertTo-DRSHtml $c.Type)</td><td>$(ConvertTo-DRSHtml $c.Path)</td><td class='small'>$(ConvertTo-DRSHtml $c.Old)</td><td class='small'>$(ConvertTo-DRSHtml $c.New)</td></tr>"
    }
    $intelRows=''
    foreach($name in @('LOLDrivers','CISA_KEV','Microsoft_Driver_Blocklist')){
        $src=$null
        try{$src=$Report.intelligence.manifest.sources[$name]}catch{}
        if($src){
            $intelRows+="<tr><td>$(ConvertTo-DRSHtml $name)</td><td>$(ConvertTo-DRSHtml $src.status)</td><td>$(ConvertTo-DRSHtml $src.fetched_at)</td><td class='small'>$(ConvertTo-DRSHtml $src.sha256)</td><td class='small'>$(ConvertTo-DRSHtml $src.error)</td></tr>"
        }
    }

    $policyRows=''
    foreach($p in @($Report.policy_simulation.rows|Where-Object {$_.LatestRecommendedBlock -or $_.PolicyGap}|Select-Object -First 200)){
        $cls=$(if($p.PolicyGap){'bad'}else{'warn'})
        $policyRows+="<tr><td>$(ConvertTo-DRSHtml $p.FileName)</td><td>$(ConvertTo-DRSHtml $p.FileVersion)</td><td>$($p.Running)</td><td class='$cls'>$(ConvertTo-DRSHtml $p.LatestRecommendedDecision)</td><td>$(ConvertTo-DRSHtml $p.CurrentObservedCoverage)</td><td>$(ConvertTo-DRSHtml $p.CurrentProtection)</td><td>$($p.PolicyGap)</td></tr>"
    }

    $lineageRows=''
    foreach($l in @($Report.driver_lineage.rows|Where-Object {$_.UniqueVersions -gt 1 -or $_.OlderVulnerableCopies -gt 0}|Select-Object -First 200)){
        $cls=$(if($l.OlderVulnerableCopies -gt 0){'bad'}else{'warn'})
        $lineageRows+="<tr><td>$(ConvertTo-DRSHtml $l.Identity)</td><td>$(ConvertTo-DRSHtml $l.Company)</td><td>$($l.Copies)</td><td>$($l.UniqueVersions)</td><td>$(ConvertTo-DRSHtml $l.NewestVersion)</td><td>$($l.RunningCopies)</td><td class='$cls'>$($l.OlderVulnerableCopies)</td><td>$(ConvertTo-DRSHtml $l.Status)</td><td class='small'>$(ConvertTo-DRSHtml $l.Versions)</td></tr>"
    }

    $signerRows=''
    foreach($s in @($Report.signer_intelligence.rows|Where-Object {$_.LocalSignerRisk -ne 'Normal'}|Select-Object -First 100)){
        $cls=$(if($s.LocalSignerRisk -eq 'High'){'bad'}elseif($s.LocalSignerRisk -eq 'Elevated'){'warn'}else{'warn'})
        $signerRows+="<tr><td class='small'>$(ConvertTo-DRSHtml $s.Signer)</td><td>$($s.Drivers)</td><td>$($s.RunningDrivers)</td><td>$($s.LolDriversKnown)</td><td>$($s.LatestMicrosoftBlocked)</td><td>$($s.InvalidOrUntrustedSignatures)</td><td>$($s.LocalSignerRiskScore)</td><td class='$cls'>$(ConvertTo-DRSHtml $s.LocalSignerRisk)</td></tr>"
    }

    $remRows=''
    foreach($x in @($Report.remediation.actions|Select-Object -First 250)){
        $remRows+="<tr><td>$(ConvertTo-DRSHtml $x.Priority)</td><td>$(ConvertTo-DRSHtml $x.ItemType)</td><td>$(ConvertTo-DRSHtml $x.Driver)</td><td>$(ConvertTo-DRSHtml $x.CVE)</td><td>$(ConvertTo-DRSHtml $x.Urgency)</td><td>$(ConvertTo-DRSHtml $x.ActionType)</td><td>$($x.RebootLikely)</td><td>$(ConvertTo-DRSHtml $x.BusinessImpact)</td><td class='small'>$(ConvertTo-DRSHtml $x.Summary)</td></tr>"
    }

    $timelineRows=''
    foreach($e in @($Report.timeline.events|Sort-Object Time -Descending|Select-Object -First 200)){
        $timelineRows+="<tr><td>$(ConvertTo-DRSHtml $e.Time)</td><td>$(ConvertTo-DRSHtml $e.Type)</td><td>$(ConvertTo-DRSHtml $e.Provider)</td><td>$(ConvertTo-DRSHtml $e.EventId)</td><td class='small'>$(ConvertTo-DRSHtml $e.Driver)</td><td class='small'>$(ConvertTo-DRSHtml $e.SHA256)</td><td>$(ConvertTo-DRSHtml $e.SignatureStatus)</td></tr>"
    }

    $graphRows=''
    foreach($g in @($Report.evidence_graph.graphs|Select-Object -First 100)){
        $evidence=@($g.Nodes|ForEach-Object{"$($_.Type): $($_.Label) — $($_.Evidence)"}) -join ' | '
        $graphRows+="<tr><td>$(ConvertTo-DRSHtml $g.Driver)</td><td>$(@($g.Nodes).Count)</td><td>$(@($g.Edges).Count)</td><td class='small'>$(ConvertTo-DRSHtml $evidence)</td></tr>"
    }

    $packageRows=''
    foreach($p in @($Report.package_intelligence.packages|Sort-Object HardwareExposureScore -Descending|Select-Object -First 300)){
        $cls=$(if($p.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')){'bad'}elseif($p.Unused -or $p.DeviceProblems -gt 0){'warn'}else{'ok'})
        $packageRows+="<tr><td>$(ConvertTo-DRSHtml $p.PublishedName)</td><td>$(ConvertTo-DRSHtml $p.OriginalName)</td><td>$(ConvertTo-DRSHtml $p.ProviderName)</td><td>$(ConvertTo-DRSHtml $p.DriverVersion)</td><td>$($p.DevicesCount)</td><td>$($p.DeviceProblems)</td><td>$($p.Unused)</td><td class='$cls'><b>$(ConvertTo-DRSHtml $p.TrustStatus)</b></td><td>$(ConvertTo-DRSHtml $p.CatalogSignatureStatus)</td><td>$(ConvertTo-DRSHtml $p.CatalogMembershipVerification)</td><td>$($p.HardwareExposureScore)<br>$(ConvertTo-DRSHtml $p.HardwareExposureLevel)</td><td>$($p.BootCritical)</td><td>$($p.CodeIntegrityBlockOrAuditCount)</td><td>$(ConvertTo-DRSHtml $p.FingerprintCompleteness)</td><td class='small'>$(ConvertTo-DRSHtml $p.PackageFingerprint)</td></tr>"
    }

    $deviceProblemRows=''
    foreach($d in @($Report.package_intelligence.device_problems|Select-Object -First 200)){
        $deviceProblemRows+="<tr><td>$(ConvertTo-DRSHtml $d.DeviceName)</td><td>$(ConvertTo-DRSHtml $d.InfName)</td><td>$(ConvertTo-DRSHtml $d.DeviceID)</td><td>$(ConvertTo-DRSHtml $d.HardwareID)</td><td>$(ConvertTo-DRSHtml $d.Status)</td><td>$($d.ConfigManagerErrorCode)</td><td>$($d.Started)</td><td>$(ConvertTo-DRSHtml $d.DriverVersion)</td></tr>"
    }

    $ciDecisionRows=''
    foreach($c in @($Report.package_intelligence.code_integrity_decisions|Where-Object {$_.Decision -ne 'Observed'}|Sort-Object Time -Descending|Select-Object -First 200)){
        $cls=$(if($c.Decision -eq 'BlockedOrSignatureFailure'){'bad'}elseif($c.Decision -eq 'AuditWouldBlock'){'warn'}else{'warn'})
        $ciDecisionRows+="<tr><td>$(ConvertTo-DRSHtml $c.Time)</td><td>$(ConvertTo-DRSHtml $c.EventId)</td><td class='$cls'><b>$(ConvertTo-DRSHtml $c.Decision)</b></td><td>$(ConvertTo-DRSHtml $c.Confidence)</td><td class='small'>$(ConvertTo-DRSHtml $c.FilePath)</td><td class='small'>$(ConvertTo-DRSHtml $c.Reason)</td></tr>"
    }

    $baselineRows=''
    foreach($b in @($Report.package_intelligence.baseline_changes|Select-Object -First 300)){
        $cls=$(if($b.Severity -eq 'High'){'bad'}else{'warn'})
        $baselineRows+="<tr><td class='$cls'>$(ConvertTo-DRSHtml $b.Severity)</td><td>$(ConvertTo-DRSHtml $b.Type)</td><td>$(ConvertTo-DRSHtml $b.PublishedName)</td><td>$(ConvertTo-DRSHtml $b.OldVersion)</td><td>$(ConvertTo-DRSHtml $b.NewVersion)</td><td class='small'>$(ConvertTo-DRSHtml $b.OldFingerprint)</td><td class='small'>$(ConvertTo-DRSHtml $b.NewFingerprint)</td><td class='small'>$(ConvertTo-DRSHtml $b.Reason)</td></tr>"
    }

    $packageGraphRows=''
    foreach($g in @($Report.package_intelligence.trust_graphs|Select-Object -First 150)){
        $types=@($g.Nodes|ForEach-Object{$_.Type}|Group-Object|ForEach-Object{"$($_.Name)=$($_.Count)"}) -join ', '
        $packageGraphRows+="<tr><td>$(ConvertTo-DRSHtml $g.Package)</td><td>$(@($g.Nodes).Count)</td><td>$(@($g.Edges).Count)</td><td>$(ConvertTo-DRSHtml $types)</td><td class='small'>$(ConvertTo-DRSHtml $g.Fingerprint)</td></tr>"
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
<div class="card"><div class="big bad">$($Report.statistics.applicability_confirmed)</div>Confirmed CVE</div>
<div class="card"><div class="big bad">$($Report.statistics.applicability_affected)</div>Affected</div>
<div class="card"><div class="big warn">$($Report.statistics.applicability_research_leads)</div>Research leads</div>
<div class="card"><div class="big ok">$($Report.statistics.applicability_not_affected)</div>Not affected</div>
<div class="card"><div class="big warn">$($Report.statistics.applicability_stale_mappings)</div>Stale mappings</div>
<div class="card"><div class="big bad">$($Report.statistics.cisa_kev_findings)</div>KEV findings</div>
<div class="card"><div class="big bad">$($Report.statistics.ms_blocklist_coverage_gaps)</div>MS policy gaps</div>
<div class="card"><div class="big warn">$($Report.statistics.lineage_vulnerable_history)</div>Lineage alerts</div>
<div class="card"><div class="big warn">$($Report.statistics.signer_elevated)</div>Signer alerts</div>
<div class="card"><div class="big">$($Report.statistics.driver_packages)</div>Driver packages</div>
<div class="card"><div class="big warn">$($Report.statistics.unused_driver_packages)</div>Unused packages</div>
<div class="card"><div class="big bad">$($Report.statistics.package_trust_issues)</div>Package trust</div>
<div class="card"><div class="big warn">$($Report.statistics.device_problems)</div>Device problems</div>
<div class="card"><div class="big bad">$($Report.statistics.package_baseline_changes)</div>Package drift</div>
<div class="card"><div class="big warn">$($Report.statistics.hardware_exposure_high)</div>HW exposure ≥60</div>
<div class="card"><div class="big warn">$($Report.statistics.code_integrity_blocks)</div>CI block/audit</div>
<div class="card"><div class="big">$($Report.statistics.remediation_actions)</div>Actions</div>
<div class="card"><div class="big">$(if($Report.sigma_rules){$Report.sigma_rules.generated}else{0})</div>Sigma rules</div>
</div>
<h2>Protection posture</h2>
<p>HVCI: <b>$($Report.protection.HVCIRegistryEnabled)</b> &nbsp; VBS: <b>$(ConvertTo-DRSHtml $Report.protection.VBSRuntimeStatus)</b> &nbsp; Driver blocklist: <b>$($Report.protection.VulnerableDriverBlocklistEnabled)</b> &nbsp; Secure Boot: <b>$(ConvertTo-DRSHtml $Report.protection.SecureBoot)</b></p>
<p>App Control source: <b>$(ConvertTo-DRSHtml $Report.app_control.source)</b> &nbsp; Policies discovered: <b>$($Report.app_control.policy_count)</b> &nbsp; Enforced: <b>$($Report.app_control.enforced_count)</b></p>
<h2>Active security products</h2><table><tr><th>Product</th><th>Confidence</th><th>Active</th><th>Evidence</th></tr>$spRows</table>
<h2>Prioritized findings & exploitability</h2>
<p class="muted">Click a driver name to open its Vulnerability Investigation page with exact match evidence, external sources (including GitHub searches), safe validation commands, exploitability/PrivEsc scoring and remediation context. Scores do not prove exploit success.</p>
<table><tr><th>Priority</th><th>Remediation</th><th>Driver</th><th>Package / trust</th><th>HW exposure</th><th>Class</th><th>Running</th><th>Current exploitability</th><th>Potential if loaded</th><th>PrivEsc</th><th>Research</th><th>Intel matches</th><th>Max CVSS</th><th>Public PoC ref</th><th>Reachability</th><th>Primitive</th><th>Privilege assessment</th><th>Policy</th><th>Why</th></tr>$fRows</table>
<h2>CVE applicability</h2>
<p class="muted">Research mappings are evaluated against exact known evidence, the local Windows release/build, curated Microsoft/NVD affected ranges and mapping freshness. <b>ResearchLead</b> remains unresolved; <b>NotAffected</b> means the local OS/build falls outside the bundled affected scope; <b>StaleMapping</b> means the supplied CVE-to-driver association is no longer valid.</p>
<table><tr><th>Driver</th><th>Version</th><th>CVE</th><th>Status</th><th>Confidence</th><th>Current OS</th><th>Current build</th><th>Affected range</th><th>CVSS</th><th>KEV</th><th>Reason</th></tr>$leadRows</table>
<h2>Intelligence snapshot</h2>
<p class="muted">Best-effort source cache used by this scan. A failed refresh does not invalidate cached data and does not abort an offline scan.</p>
<table><tr><th>Source</th><th>Status</th><th>Fetched</th><th>SHA256</th><th>Error</th></tr>$intelRows</table>
<p>LOLDrivers entries: <b>$($Report.intelligence.loldrivers_entries)</b> &nbsp; samples: <b>$($Report.intelligence.loldrivers_samples)</b> &nbsp; CISA KEV entries: <b>$($Report.intelligence.kev_entries)</b></p>
<p>Latest Microsoft blocklist exact hashes: <b>$($Report.intelligence.microsoft_blocklist.LatestExactHashes)</b> &nbsp; Core source hashes: <b>$($Report.intelligence.microsoft_blocklist.CoreExactHashes)</b> &nbsp; Coverage-gap candidates on this host: <b>$($Report.intelligence.microsoft_blocklist.CoverageGapCandidates)</b></p>

<h2>Policy simulation</h2>
<p class="muted">Read-only comparison. DriverRiskScout does not enable, merge or deploy App Control policies.</p>
<table><tr><th>Driver</th><th>Version</th><th>Running</th><th>Latest Microsoft decision</th><th>Current observed coverage</th><th>Protection</th><th>Gap</th></tr>$policyRows</table>

<h2>Driver lineage</h2>
<p class="muted">Groups related driver copies/versions and highlights retained older vulnerable or blocked copies.</p>
<table><tr><th>Identity</th><th>Company</th><th>Copies</th><th>Versions</th><th>Newest</th><th>Running</th><th>Older vulnerable</th><th>Status</th><th>Version list</th></tr>$lineageRows</table>

<h2>Signer intelligence</h2>
<p class="muted">Local signer correlation only. This is not a global certificate reputation verdict.</p>
<table><tr><th>Signer</th><th>Drivers</th><th>Running</th><th>LOLDrivers known</th><th>Latest MS blocked</th><th>Invalid/untrusted</th><th>Score</th><th>Local risk</th></tr>$signerRows</table>

<h2>Driver Package Intelligence</h2>
<p class="muted">Package provenance links published/original INF, DriverStore package, catalog, package files and bound PnP devices. Trust states are evidence levels, not vulnerability verdicts. Catalog membership verification requires SignTool; otherwise the report records that only catalog signature state could be checked.</p>
<table><tr><th>Published INF</th><th>Original INF</th><th>Provider</th><th>Version</th><th>Devices</th><th>Problems</th><th>Unused</th><th>Trust</th><th>CAT signature</th><th>CAT membership</th><th>Hardware exposure</th><th>Boot critical</th><th>CI block/audit</th><th>Fingerprint evidence</th><th>Fingerprint</th></tr>$packageRows</table>

<h2>PnP device problems</h2>
<table><tr><th>Device</th><th>INF</th><th>Device ID</th><th>Hardware ID</th><th>Status</th><th>Problem code</th><th>Started</th><th>Driver version</th></tr>$deviceProblemRows</table>

<h2>Code Integrity decisions</h2>
<p class="muted">Interpretation of existing Code Integrity telemetry. Block/audit wording is classified conservatively and does not trigger any driver action.</p>
<table><tr><th>Time</th><th>Event ID</th><th>Decision</th><th>Confidence</th><th>File</th><th>Reason</th></tr>$ciDecisionRows</table>

<h2>Golden package baseline / drift</h2>
<p class="muted">Golden baselines are only written when explicitly requested. Same-version/different-fingerprint drift is highlighted separately from normal version changes.</p>
<table><tr><th>Severity</th><th>Type</th><th>Package</th><th>Old version</th><th>New version</th><th>Old fingerprint</th><th>New fingerprint</th><th>Reason</th></tr>$baselineRows</table>

<h2>Package trust graph</h2>
<table><tr><th>Package</th><th>Nodes</th><th>Edges</th><th>Node types</th><th>Fingerprint</th></tr>$packageGraphRows</table>

<h2>Remediation planner</h2>
<table><tr><th>Priority</th><th>Type</th><th>Driver</th><th>CVE</th><th>Urgency</th><th>Action</th><th>Reboot likely</th><th>Business impact</th><th>Summary</th></tr>$remRows</table>

<h2>Driver timeline</h2>
<p class="muted">Correlated Sysmon driver-load, Code Integrity, driver-install and Service Control Manager telemetry.</p>
<table><tr><th>Time</th><th>Type</th><th>Provider</th><th>Event ID</th><th>Driver</th><th>SHA256</th><th>Signature status</th></tr>$timelineRows</table>

<h2>Evidence graph</h2>
<p class="muted">Explainability view: each row links a driver to exact hashes, CVEs, public intelligence, signer/service and observed telemetry evidence.</p>
<table><tr><th>Driver</th><th>Nodes</th><th>Edges</th><th>Evidence</th></tr>$graphRows</table>

<h2>Protection changes</h2><table><tr><th>Protection</th><th>Old</th><th>New</th><th>Severity</th></tr>$pcRows</table>
<h2>Driver changes</h2><table><tr><th>Type</th><th>Path</th><th>Old</th><th>New</th></tr>$dcRows</table>
<p class="muted">Scores are remediation/exposure priorities. Static import, device and IOCTL observations are heuristics and are not proof of exploitability.</p>
</body></html>
"@
    Set-Content $Path $html -Encoding UTF8
}

Export-ModuleMember -Function *
