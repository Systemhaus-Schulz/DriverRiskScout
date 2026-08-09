Set-StrictMode -Version 2.0

function New-DRSWazuhEvents {
    param($ReportV2)
    $events=New-Object System.Collections.Generic.List[object]
    $events.Add([ordered]@{driver_risk_scout=[ordered]@{
        type='summary';computer=$ReportV2.host.computer_name;version=$ReportV2.tool.version;scan_id=$ReportV2.scan_id;
        files=$ReportV2.statistics.files;known=$ReportV2.statistics.known;suspicious=$ReportV2.statistics.suspicious;
        critical=$ReportV2.statistics.critical;high=$ReportV2.statistics.high;medium=$ReportV2.statistics.medium;
        security_products=(@($ReportV2.security_products.products|Where-Object active|ForEach-Object product) -join ',');
        timestamp=$ReportV2.created_at
    }})|Out-Null
    foreach($f in @($ReportV2.findings)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='finding';computer=$ReportV2.host.computer_name;version=$ReportV2.tool.version;scan_id=$ReportV2.scan_id;
            priority=$f.Priority;score=$f.RemediationScore;classification=$f.Classification;driver=$f.FileName;path=$f.Path;
            sha256=$f.SHA256;running=$f.Running;recent_load=$f.RecentLoad;cves=$f.CVEs;
            policy_assessment=$f.PolicyAssessment;why_flagged=$f.WhyFlagged;microsoft_blocklist_exact=$f.MicrosoftBlocklistExact;threat_profile=$f.ThreatProfileProjects;threat_profile_confidence=$f.ThreatProfileConfidence;broad_device_acl=$f.BroadDeviceAcl;
            exploitability_score=$f.CurrentExploitabilityScore;exploitability_level=$f.CurrentExploitabilityLevel;potential_if_loaded_score=$f.PotentialIfLoadedScore;
            privilege_escalation_score=$f.PrivilegeEscalationScore;privilege_escalation_assessment=$f.PrivilegeEscalationAssessment;reachability=$f.Reachability;primitive=$f.Primitive;
            exploit_intel_matches=$f.ExploitIntelMatchCount;exploit_intel_cves=(@($f.ExploitIntelCves) -join ',');
            exploit_intel_max_cvss=$f.ExploitIntelMaxCVSS;research_maturity_score=$f.ResearchMaturityScore;
            public_poc_reference=$f.HasPublicPoCReference;exploit_intel_types=(@($f.ExploitIntelTypes) -join ',');
            timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($f in @($ReportV2.findings)){
        if(([int]$f.MatchingCodeIntegrityEvents -gt 0) -or ([int]$f.MatchingDriverInstallEvents -gt 0) -or ([int]$f.MatchingSysmonDriverLoadEvents -gt 0)){
            $events.Add([ordered]@{driver_risk_scout=[ordered]@{
                type='lab_validation_observation';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
                driver=$f.FileName;path=$f.Path;code_integrity_matches=$f.MatchingCodeIntegrityEvents;
                driver_install_matches=$f.MatchingDriverInstallEvents;sysmon_load_matches=$f.MatchingSysmonDriverLoadEvents;
                block_evidence=$f.BlockEvidence;block_confidence=$f.BlockEvidenceConfidence;timestamp=$ReportV2.created_at
            }})|Out-Null
        }
    }
    foreach($c in @($ReportV2.changes.driver_changes)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type=[string]$c.Type;computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;path=$c.Path;old=$c.Old;new=$c.New;timestamp=$c.Timestamp
        }})|Out-Null
    }
    foreach($c in @($ReportV2.changes.protection_changes)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='protection_changed';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;protection=$c.Protection;old=$c.Old;new=$c.New;severity=$c.Severity;timestamp=$c.Timestamp
        }})|Out-Null
    }

    foreach($c in @($ReportV2.changes.security_product_changes)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type=[string]$c.Type;computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            security_product=$c.Product;old=$c.Old;new=$c.New;severity=$c.Severity;timestamp=$c.Timestamp
        }})|Out-Null
    }
    return $events.ToArray()
}

function Write-DRSWazuhNdjson {
    param([array]$Events,[string]$Path)
    $parent=Split-Path $Path -Parent
    if($parent -and -not (Test-Path $parent)){New-Item -ItemType Directory $parent -Force|Out-Null}
    $lines=@($Events|ForEach-Object{$_|ConvertTo-Json -Compress -Depth 20})
    Set-Content $Path $lines -Encoding UTF8
}

Export-ModuleMember -Function *
