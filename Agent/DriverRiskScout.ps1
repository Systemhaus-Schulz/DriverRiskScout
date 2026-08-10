<#
.SYNOPSIS
  DriverRiskScout 2.3.5 - Windows driver exposure, security-product and policy assessment agent.

.DESCRIPTION
  Runs the proven read-only kernel-driver core, enriches it with AV/EDR inventory,
  App Control/CiTool policy state, PnP provenance, explainable multi-score risk,
  first/last-seen history, protection regression detection, Wazuh change events,
  local HTML/JSON/CSV reporting, offline spool, and optional client->collector upload.

  No IOCTL exploitation, security-product tampering, driver loading/unloading,
  process termination or policy modification is performed.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config\config.json'),
    [ValidateSet('Local','Agent')][string]$Mode,
    [string]$OutputDirectory,
    [switch]$NoNetwork,
    [switch]$EnableDeviceAclProbe,
    [switch]$EnableExploitIntel,
    [switch]$GenerateSigmaRules,
    [string]$ExploitDbPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'

if($PSVersionTable.PSVersion.Major -lt 7){
    throw "DriverRiskScout 2.3.5 requires PowerShell 7.x (pwsh.exe). Detected: $($PSVersionTable.PSVersion)"
}

$ToolVersion='2.3.5'
$moduleDir=Join-Path $PSScriptRoot 'Modules'
foreach($m in @('Common','SecurityProducts','AppControl','Provenance','State','CollectorClient','Wazuh','Reporting','Timeline','Exploitability','ExploitIntel','Sigma','Investigation','LabValidation')){
    Import-Module (Join-Path $moduleDir "$m.psm1") -Force -DisableNameChecking
}
Import-Module (Join-Path $moduleDir 'RiskEngine.psm1') -Force -DisableNameChecking

$config=Get-DRSConfig $ConfigPath
if($Mode){$config.Mode=$Mode}
if($EnableDeviceAclProbe){$config.Scan.EnableDeviceAclProbe=$true}
if($EnableExploitIntel){$config.Scan.EnableExploitIntel=$true}
if($GenerateSigmaRules){$config.Scan.GenerateSigmaRules=$true}
if($ExploitDbPath){$config.Scan.ExploitDbPath=$ExploitDbPath}

$reportsRoot=Initialize-DRSDirectory ([string]$config.Output.Root)
$stateRoot=Initialize-DRSDirectory ([string]$config.State.Root)
$spoolRoot=Initialize-DRSDirectory ([string]$config.State.SpoolRoot)
$cacheRoot=Initialize-DRSDirectory ([string]$config.State.CacheRoot)
$identity=Get-DRSAgentIdentity -StateRoot $stateRoot -Config $config
Remove-DRSOldReports -Root $reportsRoot -KeepDays ([int]$config.Output.KeepReportsDays)

$scanId=[guid]::NewGuid().ToString()
if(-not $OutputDirectory){$OutputDirectory=Join-Path $reportsRoot ("{0}-{1}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'),$env:COMPUTERNAME)}
$null=Initialize-DRSDirectory $OutputDirectory
$logPath=Join-Path $OutputDirectory 'DriverRiskScout.log.jsonl'
Write-DRSLog -LogPath $logPath -Message "DriverRiskScout $ToolVersion starting" -Data @{scan_id=$scanId;mode=$config.Mode;pwsh=[string]$PSVersionTable.PSVersion}

try{
    $collectorDeliveryFailed=$false
    if([bool]$config.Collector.Enabled -and [bool]$config.Collector.RetrySpoolBeforeScan){
        $spoolResults=@(Send-DRSPendingSpool -Config $config -SpoolRoot $spoolRoot -LogPath $logPath)
        if($spoolResults.Count){Write-DRSLog -LogPath $logPath -Message "Retried pending collector spool" -Data @{items=$spoolResults.Count}}
    }

    $previousBaseline=Join-Path $stateRoot 'baseline.json'
    $core=Join-Path $PSScriptRoot 'Core\DriverRiskScout-Core.ps1'
    $coreArgs=@{
        OutputDirectory=$OutputDirectory
        LookbackDays=[int]$config.Scan.LookbackDays
        IncludeStopped=[bool]$config.Scan.IncludeStopped
        SkipDriverStore=(-not [bool]$config.Scan.DriverStore)
        SkipEventLogs=(-not [bool]$config.Scan.EventLogs)
        EnableNvdLookup=[bool]$config.Scan.EnableNvdLookup
        EnableYara=[bool]$config.Scan.EnableYara
        EnableDeviceAclProbe=[bool]$config.Scan.EnableDeviceAclProbe
        EnableOnlineCertificateRevocation=[bool]$config.Scan.EnableOnlineCertificateRevocation
        MaxDeviceAclProbes=[int]$config.Scan.MaxDeviceAclProbes
        MaxParallelism=[int]$config.Performance.MaxParallelism
        NoNetwork=$NoNetwork
        PersistentAnalysisCacheDirectory=(Join-Path $cacheRoot 'pe')
    }
    if([string]$config.Scan.YaraExecutable){$coreArgs.YaraExecutable=[string]$config.Scan.YaraExecutable}
    if(Test-Path $previousBaseline -PathType Leaf){$coreArgs.CompareBaseline=$previousBaseline}

    Write-DRSLog -LogPath $logPath -Message 'Running kernel-driver core assessment'
    & $core @coreArgs

    $coreReportPath=Join-Path $OutputDirectory 'report.json'
    if(-not (Test-Path $coreReportPath)){throw 'Core report.json was not produced.'}
    $coreReport=Get-Content $coreReportPath -Raw|ConvertFrom-Json -Depth 50
    $inventory=@(Import-Csv (Join-Path $OutputDirectory 'driver-inventory.csv'))
    $coreFindings=@($coreReport.Findings)
    $ciEvents=@()
    $ciPath=Join-Path $OutputDirectory 'codeintegrity-events.csv'
    if(Test-Path $ciPath){$ciEvents=@(Import-Csv $ciPath)}
    $driverInstallEvents=@()
    foreach($candidate in @('driver-install-events.csv','service-install-events.csv')){
        $ep=Join-Path $OutputDirectory $candidate
        if(Test-Path $ep){$driverInstallEvents+=@(Import-Csv $ep)}
    }
    $sysmonDriverEvents=@()
    foreach($candidate in @('sysmon-driver-load-events.csv','sysmon-events.csv')){
        $ep=Join-Path $OutputDirectory $candidate
        if(Test-Path $ep){$sysmonDriverEvents+=@(Import-Csv $ep)}
    }

    # Security product inventory
    Write-DRSLog -LogPath $logPath -Message 'Collecting AV/EDR inventory'
    $security=Get-DRSSecurityProducts -ProfilePath (Join-Path $PSScriptRoot 'profiles\security-products.json') -DriverInventory $inventory

    # App Control / CiTool
    Write-DRSLog -LogPath $logPath -Message 'Collecting App Control policy state'
    $appControl=Get-DRSAppControlPolicies

    # PnP provenance
    Write-DRSLog -LogPath $logPath -Message 'Resolving driver provenance'
    $provIndex=Get-DRSDriverProvenanceIndex
    $prov=@(Add-DRSProvenance -Inventory $inventory -Index $provIndex)
    $prov|Export-Csv (Join-Path $OutputDirectory 'driver-provenance.csv') -NoTypeInformation -Encoding UTF8
    $provByPath=@{};foreach($p in $prov){$provByPath[[string]$p.Path]=$p}

    # Explainable scores
    $enrichedFindings=@(Add-DRSExplainableRisk -Findings $coreFindings -Protection $coreReport.Protection -AppControl $appControl -CodeIntegrityEvents $ciEvents -ProvenanceByPath $provByPath)

    # Exploitability / reachability / privilege-impact assessment.
    # Detection-only: no driver is loaded, exploited or sent IOCTLs.
    $exploitability=@(Add-DRSExploitabilityAssessment -Findings $enrichedFindings -Protection $coreReport.Protection -AppControl $appControl -PolicyPath (Join-Path $PSScriptRoot 'profiles\exploitability-policy.json'))
    $exploitByPath=@{}
    foreach($e in $exploitability){$exploitByPath[([string]$e.Path).ToLowerInvariant()]=$e}
    foreach($f in $enrichedFindings){
        $ek=([string]$f.Path).ToLowerInvariant()
        if($exploitByPath.ContainsKey($ek)){
            $e=$exploitByPath[$ek]
            foreach($p in $e.PSObject.Properties){
                if($p.Name -in @('FileName','Path','SHA256')){continue}
                $f|Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
            }
        }
    }

    # Exploit Intelligence: bundled user-supplied CVE/PoC research mappings.
    # This is evidence enrichment only; no PoC is downloaded, built or executed.
    $exploitIntel=@()
    $exploitInventoryLeads=@()
    if([bool]$config.Scan.EnableExploitIntel){
        $dbPath=Resolve-DRSExploitDbPath -Path ([string]$config.Scan.ExploitDbPath) -AgentRoot $PSScriptRoot
        $findingCount=@($enrichedFindings).Count
        $inventoryCount=@($inventory).Count
        Write-DRSLog -LogPath $logPath -Message 'Collecting exploit intelligence' -Data @{database=$dbPath;online=[bool]$config.Scan.EnableExploitIntelOnline;findings=$findingCount;inventory=$inventoryCount}

        # A clean host may legitimately have zero prioritized findings. In that case
        # skip finding enrichment, but still correlate the full driver inventory with
        # the research database so research leads are not lost.
        if($findingCount -gt 0){
            $exploitIntel=@(Add-DRSExploitIntel -Findings @($enrichedFindings) -DatabasePath $dbPath -CacheRoot $cacheRoot `
                -EnableOnline ([bool]$config.Scan.EnableExploitIntelOnline) -NoNetwork:$NoNetwork)
        } else {
            $exploitIntel=@()
            Write-DRSLog -LogPath $logPath -Message 'Exploit intelligence finding enrichment skipped: no prioritized findings'
        }

        $exploitInventoryLeads=@(Get-DRSExploitIntelInventoryLeads -Inventory @($inventory) -DatabasePath $dbPath)
        $exploitInventoryLeads|Export-Csv (Join-Path $OutputDirectory 'exploit-intel-inventory-leads.csv') -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject @($exploitInventoryLeads) -Depth 20|Set-Content (Join-Path $OutputDirectory 'exploit-intel-inventory-leads.json') -Encoding UTF8

        $intelByPath=@{}
        foreach($ei in $exploitIntel){$intelByPath[([string]$ei.Path).ToLowerInvariant()]=$ei}
        foreach($f in $enrichedFindings){
            $key=([string]$f.Path).ToLowerInvariant()
            if($intelByPath.ContainsKey($key)){
                $ei=$intelByPath[$key]
                $f|Add-Member -NotePropertyName ExploitIntelMatchCount -NotePropertyValue ([int]$ei.MatchCount) -Force
                $f|Add-Member -NotePropertyName ExploitIntelMatches -NotePropertyValue @($ei.Matches) -Force
                $f|Add-Member -NotePropertyName ExploitIntelCves -NotePropertyValue @($ei.CVEs) -Force
                $f|Add-Member -NotePropertyName ExploitIntelReferences -NotePropertyValue @($ei.References) -Force
                $f|Add-Member -NotePropertyName ExploitIntelTypes -NotePropertyValue @($ei.ExploitTypes) -Force
                $f|Add-Member -NotePropertyName ExploitIntelMaxCVSS -NotePropertyValue ([double]$ei.MaxCVSS) -Force
                $f|Add-Member -NotePropertyName HasPublicPoCReference -NotePropertyValue ([bool]$ei.HasPublicPoCReference) -Force
                $f|Add-Member -NotePropertyName ExploitIntelSourceVerifiedFlag -NotePropertyValue ([bool]$ei.SourceVerifiedFlag) -Force
                $f|Add-Member -NotePropertyName ResearchMaturityScore -NotePropertyValue ([int]$ei.ResearchMaturityScore) -Force
                $f|Add-Member -NotePropertyName ExploitIntelSummary -NotePropertyValue ([string]$ei.Summary) -Force

                # Merge CVEs without discarding CVEs already found by other sources.
                $merged=New-Object System.Collections.Generic.List[string]
                foreach($raw in @($f.CVEs,$f.ExploitIntelCves)){
                    foreach($part in @($raw)){
                        foreach($piece in ([string]$part -split '[,;|\s]+')){
                            $cv=$piece.Trim().ToUpperInvariant()
                            if($cv -match '^CVE-\d{4}-\d{4,}$' -and -not $merged.Contains($cv)){$merged.Add($cv)}
                        }
                    }
                }
                $f|Add-Member -NotePropertyName CVEList -NotePropertyValue $merged.ToArray() -Force
            }
        }
        $exploitIntel|ConvertTo-Json -Depth 30|Set-Content (Join-Path $OutputDirectory 'exploit-intel.json') -Encoding UTF8
    } else {
        foreach($f in $enrichedFindings){
            $f|Add-Member -NotePropertyName ExploitIntelMatchCount -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName ExploitIntelMatches -NotePropertyValue @() -Force
            $f|Add-Member -NotePropertyName ExploitIntelCves -NotePropertyValue @() -Force
            $f|Add-Member -NotePropertyName ExploitIntelReferences -NotePropertyValue @() -Force
            $f|Add-Member -NotePropertyName ExploitIntelTypes -NotePropertyValue @() -Force
            $f|Add-Member -NotePropertyName ExploitIntelMaxCVSS -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName HasPublicPoCReference -NotePropertyValue $false -Force
            $f|Add-Member -NotePropertyName ExploitIntelSourceVerifiedFlag -NotePropertyValue $false -Force
            $f|Add-Member -NotePropertyName ResearchMaturityScore -NotePropertyValue 0 -Force
            $f|Add-Member -NotePropertyName ExploitIntelSummary -NotePropertyValue 'Exploit intelligence disabled' -Force
        }
    }

    # First/last seen + change detection
    $history=Update-DRSFileHistory -Inventory $inventory -HistoryPath (Join-Path $stateRoot 'file-history.json') -SuppressInitialChangeEvents ([bool]$config.State.SuppressInitialChangeEvents)
    $protectionChanges=@(Compare-DRSProtectionState -Current $coreReport.Protection -StatePath (Join-Path $stateRoot 'protection-state.json'))
    $securityProductChanges=@(Compare-DRSSecurityProductState -Products $security.Products -StatePath (Join-Path $stateRoot 'security-products-state.json') -SuppressInitialChangeEvents ([bool]$config.State.SuppressInitialChangeEvents))
    $timeline=@(New-DRSDriverTimeline -OutputDirectory $OutputDirectory)
    $timeline|Export-Csv (Join-Path $OutputDirectory 'driver-timeline.csv') -NoTypeInformation -Encoding UTF8
    $securityProductChanges|Export-Csv (Join-Path $OutputDirectory 'security-product-changes.csv') -NoTypeInformation -Encoding UTF8
    foreach($f in $enrichedFindings){
        $key=([string]$f.Path).ToLowerInvariant()
        $histKey=$null
        foreach($hk in $history.History.Keys){if(([string]$hk) -eq $key){$histKey=$hk;break}}
        if($histKey){
            $h=$history.History[$histKey]
            $f|Add-Member -NotePropertyName FirstSeen -NotePropertyValue ([string]$h.first_seen) -Force
            $f|Add-Member -NotePropertyName LastSeen -NotePropertyValue ([string]$h.last_seen) -Force
        }
    }
    # Vulnerability Investigation Console records: source evidence, external research links
    # and safe read-only validation commands.
    $investigations=@(New-DRSInvestigationRecords -Findings $enrichedFindings -Protection $coreReport.Protection -AppControl $appControl)
    $investigationByPath=@{}
    foreach($i in $investigations){$investigationByPath[([string]$i.Path).ToLowerInvariant()]=$i}
    foreach($f in $enrichedFindings){
        $ik=([string]$f.Path).ToLowerInvariant()
        if($investigationByPath.ContainsKey($ik)){
            $i=$investigationByPath[$ik]
            $f|Add-Member -NotePropertyName MatchEvidence -NotePropertyValue @($i.MatchEvidence) -Force
            $f|Add-Member -NotePropertyName InvestigationSources -NotePropertyValue @($i.Sources) -Force
            $f|Add-Member -NotePropertyName SafeValidationCommands -NotePropertyValue @($i.SafeValidationCommands) -Force
            $f|Add-Member -NotePropertyName CVEList -NotePropertyValue @($i.CVEList) -Force
            $f|Add-Member -NotePropertyName InvestigationConclusion -NotePropertyValue ([string]$i.Conclusion) -Force
            $f|Add-Member -NotePropertyName InvestigationSafetyNote -NotePropertyValue ([string]$i.SafetyNote) -Force
        }
    }

    # Lab Validation Mode: correlate existing Code Integrity / SCM / Sysmon telemetry.
    # It never creates or starts a driver service and never sends IOCTLs.
    $labValidation=@(New-DRSLabValidationRecords -Findings $enrichedFindings -Protection $coreReport.Protection -AppControl $appControl `
        -CodeIntegrityEvents $ciEvents -DriverInstallEvents $driverInstallEvents -SysmonDriverEvents $sysmonDriverEvents)
    $labByPath=@{}
    foreach($l in $labValidation){$labByPath[([string]$l.Path).ToLowerInvariant()]=$l}
    foreach($f in $enrichedFindings){
        $lk=([string]$f.Path).ToLowerInvariant()
        if($labByPath.ContainsKey($lk)){
            $l=$labByPath[$lk]
            foreach($p in $l.PSObject.Properties){
                if($p.Name -in @('FileName','Path')){continue}
                $f|Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
            }
        }
    }
    $labValidation|Export-Csv (Join-Path $OutputDirectory 'lab-validation.csv') -NoTypeInformation -Encoding UTF8

    foreach($f in $enrichedFindings){
        if($null -eq $f.PSObject.Properties['InvestigationPage']){
            $f|Add-Member -NotePropertyName InvestigationPage -NotePropertyValue '' -Force
        }
    }
    if([bool]$config.Investigation.GenerateDetailPages){
        $investigationDir=Join-Path $OutputDirectory 'investigations'
        New-DRSInvestigationPages -Findings $enrichedFindings -Directory $investigationDir -ToolVersion $ToolVersion -Protection $coreReport.Protection -AppControl $appControl
    }

    $enrichedFindings|Export-Csv (Join-Path $OutputDirectory 'prioritized-findings-v2.csv') -NoTypeInformation -Encoding UTF8
    $exploitability|Export-Csv (Join-Path $OutputDirectory 'exploitability-assessment.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($investigations) -Depth 30|Set-Content (Join-Path $OutputDirectory 'investigations.json') -Encoding UTF8
    $security.Products|Export-Csv (Join-Path $OutputDirectory 'security-products.csv') -NoTypeInformation -Encoding UTF8
    @($appControl.Policies)|Export-Csv (Join-Path $OutputDirectory 'app-control-policies.csv') -NoTypeInformation -Encoding UTF8
    $history.Changes|Export-Csv (Join-Path $OutputDirectory 'driver-changes.csv') -NoTypeInformation -Encoding UTF8
    $protectionChanges|Export-Csv (Join-Path $OutputDirectory 'protection-changes.csv') -NoTypeInformation -Encoding UTF8

    # Persist newest baseline for next run
    Copy-Item (Join-Path $OutputDirectory 'baseline.json') $previousBaseline -Force

    $sigmaResult=$null
    if([bool]$config.Scan.GenerateSigmaRules){
        Write-DRSLog -LogPath $logPath -Message 'Generating Sigma detection rules'
        $sigmaResult=New-DRSSigmaRules -Findings $enrichedFindings -OutputDirectory $OutputDirectory -ToolVersion $ToolVersion
    }

    $medium=@($enrichedFindings|Where-Object Priority -eq 'Medium').Count
    $high=@($enrichedFindings|Where-Object Priority -eq 'High').Count
    $critical=@($enrichedFindings|Where-Object Priority -eq 'Critical').Count
    $known=@($enrichedFindings|Where-Object Classification -eq 'Known').Count
    $suspicious=@($enrichedFindings|Where-Object Classification -eq 'Suspicious').Count

    $report=[ordered]@{
        schema_version='2.3'
        scan_id=$scanId
        created_at=(Get-Date).ToString('o')
        tool=[ordered]@{name='DriverRiskScout';version=$ToolVersion;mode=[string]$config.Mode}
        host=[ordered]@{
            agent_id=[string]$identity.AgentId
            computer_name=[string]$coreReport.Host.ComputerName
            domain=[string]$identity.Domain
            site=[string]$identity.Site
            tags=@($identity.Tags)
            os_caption=[string]$coreReport.Host.OSCaption
            os_version=[string]$coreReport.Host.OSVersion
            build_number=[string]$coreReport.Host.BuildNumber
            latest_hotfix=[string]$coreReport.Host.LatestHotFix
            latest_hotfix_date=[string]$coreReport.Host.LatestHotFixDate
        }
        statistics=[ordered]@{
            files=$inventory.Count;known=$known;suspicious=$suspicious;critical=$critical;high=$high;medium=$medium;
            stale_driverstore=[int]$coreReport.Statistics.StaleDriverStore;
            exploitability_high=@($enrichedFindings|Where-Object {$_.CurrentExploitabilityScore -ge 70}).Count;
            privilege_escalation_high=@($enrichedFindings|Where-Object {$_.PrivilegeEscalationScore -ge 70}).Count;
            exploit_intel_matches=@($enrichedFindings|Where-Object {$_.ExploitIntelMatchCount -gt 0}).Count;
            public_poc_references=@($enrichedFindings|Where-Object {$_.HasPublicPoCReference}).Count;
            exploit_intel_inventory_leads=@($exploitInventoryLeads).Count;
            driver_changes=@($history.Changes).Count;protection_changes=$protectionChanges.Count;security_product_changes=$securityProductChanges.Count;timeline_events=$timeline.Count
        }
        protection=$coreReport.Protection
        app_control=[ordered]@{source=$appControl.Source;policy_count=$appControl.PolicyCount;enforced_count=$appControl.EnforcedCount;policies=$appControl.Policies}
        security_products=[ordered]@{products=$security.Products;defender=$security.Defender;security_center=$security.SecurityCenterProducts}
        findings=$enrichedFindings
        changes=[ordered]@{driver_changes=$history.Changes;protection_changes=$protectionChanges;security_product_changes=$securityProductChanges}
        threat_intel=$coreReport.ThreatIntel
        stale_driverstore=$coreReport.StaleDriverStore
        provenance_summary=[ordered]@{bound_files=@($prov|Where-Object CurrentlyBound).Count;unbound_files=@($prov|Where-Object{-not $_.CurrentlyBound}).Count};timeline_summary=[ordered]@{events=$timeline.Count;file='driver-timeline.csv'}
        source_report=[ordered]@{core_version=[string]$coreReport.Tool.Version;core_report='report.json'}
        exploit_intel=[ordered]@{
            enabled=[bool]$config.Scan.EnableExploitIntel
            online=[bool]$config.Scan.EnableExploitIntelOnline
            database=[string]$config.Scan.ExploitDbPath
            findings_with_matches=@($enrichedFindings|Where-Object {$_.ExploitIntelMatchCount -gt 0}).Count
            public_poc_references=@($enrichedFindings|Where-Object {$_.HasPublicPoCReference}).Count
            max_research_maturity=$(if($enrichedFindings.Count){(@($enrichedFindings|Measure-Object ResearchMaturityScore -Maximum).Maximum)}else{0})
            inventory_research_leads=@($exploitInventoryLeads).Count
            inventory_research_lead_file='exploit-intel-inventory-leads.csv'
            inventory_leads=@($exploitInventoryLeads|Select-Object -First 200)
        }
        sigma_rules=$(if($sigmaResult){[ordered]@{generated=$sigmaResult.RulesGenerated;directory=$sigmaResult.OutputDirectory;rules=$sigmaResult.Rules}}else{$null})
    }

    $reportPath=Join-Path $OutputDirectory 'report-v2.json'
    $report|ConvertTo-Json -Depth 60|Set-Content $reportPath -Encoding UTF8

    if([bool]$config.Output.Html){
        New-DRSV2HtmlReport -Report $report -Path (Join-Path $OutputDirectory 'DriverRiskScout-v2-report.html')
    }

    $wazuhEvents=@(New-DRSWazuhEvents -ReportV2 $report)
    if([bool]$config.Wazuh.Enabled){
        Write-DRSWazuhNdjson -Events $wazuhEvents -Path ([string]$config.Wazuh.OutputPath)
        Write-DRSWazuhNdjson -Events $wazuhEvents -Path (Join-Path $OutputDirectory 'wazuh-v2.ndjson')
    }

    # Agent/collector payload
    $payload=[ordered]@{
        schema_version='2.3'
        report=$report
        wazuh_events=$wazuhEvents
    }
    if([bool]$config.Output.IncludeFullInventoryInAgentPayload){$payload.inventory=$inventory}
    $payload.provenance=$prov

    if(([string]$config.Mode -eq 'Agent') -or [bool]$config.Collector.Enabled){
        $send=Send-DRSCollectorPayload -Config $config -Payload $payload -SpoolRoot $spoolRoot -LogPath $logPath
        Write-DRSLog -LogPath $logPath -Message 'Collector submission completed' -Data @{sent=$send.Sent;skipped=$send.Skipped;reason=$send.Reason}
        if([bool]$config.Collector.Enabled -and -not $send.Sent){$collectorDeliveryFailed=$true}
    }

    Write-DRSLog -LogPath $logPath -Message 'Scan completed' -Data @{files=$inventory.Count;known=$known;critical=$critical;high=$high;medium=$medium}
    Write-Host ""
    Write-Host "=== DriverRiskScout 2.3.5 Summary ===" -ForegroundColor Cyan
    Write-Host "Host:              $($report.host.computer_name)"
    Write-Host "Files:             $($report.statistics.files)"
    Write-Host "Known:             $known"
    Write-Host "Critical / High:   $critical / $high"
    Write-Host "Medium:            $medium"
    Write-Host "Exploitability >=70:$(@($enrichedFindings|Where-Object {$_.CurrentExploitabilityScore -ge 70}).Count)"
    Write-Host "PrivEsc score >=70:$(@($enrichedFindings|Where-Object {$_.PrivilegeEscalationScore -ge 70}).Count)"
    Write-Host "Exploit Intel:     $(@($enrichedFindings|Where-Object {$_.ExploitIntelMatchCount -gt 0}).Count) finding(s)"
    Write-Host "Public PoC refs:   $(@($enrichedFindings|Where-Object {$_.HasPublicPoCReference}).Count)"
    Write-Host "Research leads:    $(@($exploitInventoryLeads).Count) inventory mapping(s)"
    Write-Host "Sigma rules:       $(if($sigmaResult){$sigmaResult.RulesGenerated}else{0})"
    Write-Host "AV/EDR products:   $(@($security.Products|Where-Object Active).Count) active"
    Write-Host "App Control:       $($appControl.EnforcedCount) enforced policy/policies"
    Write-Host "Driver changes:    $(@($history.Changes).Count)"
    Write-Host "Protection changes:$($protectionChanges.Count)"
    Write-Host "Security changes:  $($securityProductChanges.Count)"
    Write-Host "Output:            $OutputDirectory"

    if($collectorDeliveryFailed){exit [int]$config.ExitCodes.Partial}
    if($critical -gt 0){exit [int]$config.ExitCodes.Critical}
    if($high -gt 0){exit [int]$config.ExitCodes.High}
    if($medium -gt 0){exit [int]$config.ExitCodes.Medium}
    exit 0
}catch{
    try{Write-DRSLog -LogPath $logPath -Level ERROR -Message 'DriverRiskScout failed' -Data @{error=$_.Exception.Message;stack=$_.ScriptStackTrace}}catch{}
    Write-Error $_
    exit [int]$config.ExitCodes.Error
}
