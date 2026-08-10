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
    foreach($lead in @($ReportV2.exploit_intel.inventory_leads)){
        if([string]$lead.ApplicabilityStatus -in @('Confirmed','Affected','StaleMapping')){
            $events.Add([ordered]@{driver_risk_scout=[ordered]@{
                type='cve_applicability';computer=$ReportV2.host.computer_name;version=$ReportV2.tool.version;scan_id=$ReportV2.scan_id;
                driver=$lead.FileName;path=$lead.Path;sha256=$lead.SHA256;cve=$lead.CVE;
                applicability_status=$lead.ApplicabilityStatus;applicability_confidence=$lead.ApplicabilityConfidence;
                applicability_reason=$lead.ApplicabilityReason;current_build=$lead.CurrentBuild;affected_range=$lead.AffectedRange;
                cisa_kev=$lead.CisaKev;timestamp=$ReportV2.created_at
            }})|Out-Null
        }
    }
    foreach($f in @($ReportV2.findings|Where-Object CisaKevLive)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='cisa_kev_finding';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            driver=$f.FileName;path=$f.Path;sha256=$f.SHA256;cves=(@($f.CisaKevCves) -join ',');
            running=$f.Running;priority=$f.Priority;timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($p in @($ReportV2.policy_simulation.rows|Where-Object PolicyGap)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='microsoft_blocklist_coverage_gap';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            driver=$p.FileName;path=$p.Path;sha256=$p.SHA256;running=$p.Running;
            latest_recommended_block=$p.LatestRecommendedBlock;current_core_exact=$p.CurrentCoreBlocklistExact;
            timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($l in @($ReportV2.driver_lineage.rows|Where-Object OlderVulnerableCopies -gt 0)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='driver_lineage_vulnerable_history';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            driver=$l.Identity;company=$l.Company;versions=$l.Versions;older_vulnerable=$l.OlderVulnerableCopies;
            status=$l.Status;timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($s in @($ReportV2.signer_intelligence.rows|Where-Object {$_.LocalSignerRisk -in @('High','Elevated')})){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='signer_local_risk';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            signer=$s.Signer;thumbprint=$s.Thumbprint;drivers=$s.Drivers;known_vulnerable=$s.LolDriversKnown;
            latest_ms_blocked=$s.LatestMicrosoftBlocked;risk=$s.LocalSignerRisk;score=$s.LocalSignerRiskScore;
            timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($p in @($ReportV2.package_intelligence.packages|Where-Object {$_.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')})){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='driver_package_trust_issue';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            package=$p.PublishedName;original_inf=$p.OriginalName;provider=$p.ProviderName;version=$p.DriverVersion;
            trust_status=$p.TrustStatus;devices=$p.DevicesCount;hardware_exposure=$p.HardwareExposureScore;
            fingerprint=$p.PackageFingerprint;timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($d in @($ReportV2.package_intelligence.device_problems)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='pnp_device_problem';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            device=$d.DeviceName;device_id=$d.DeviceID;inf=$d.InfName;status=$d.Status;
            problem_code=$d.ConfigManagerErrorCode;timestamp=$ReportV2.created_at
        }})|Out-Null
    }
    foreach($b in @($ReportV2.package_intelligence.baseline_changes)){
        $events.Add([ordered]@{driver_risk_scout=[ordered]@{
            type='driver_package_baseline_drift';computer=$ReportV2.host.computer_name;scan_id=$ReportV2.scan_id;
            drift_type=$b.Type;package=$b.PublishedName;old_version=$b.OldVersion;new_version=$b.NewVersion;
            severity=$b.Severity;reason=$b.Reason;timestamp=$ReportV2.created_at
        }})|Out-Null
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
    param([AllowNull()][AllowEmptyCollection()][array]$Events=@(),[string]$Path)
    $parent=Split-Path $Path -Parent
    if($parent -and -not (Test-Path $parent)){New-Item -ItemType Directory $parent -Force|Out-Null}
    $lines=@($Events|ForEach-Object{$_|ConvertTo-Json -Compress -Depth 20})
    Set-Content $Path $lines -Encoding UTF8
}

Export-ModuleMember -Function *
