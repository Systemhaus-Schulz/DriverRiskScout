<#
.SYNOPSIS
  DriverRiskScout 3.1.0 - Windows driver exposure, security-product and policy assessment agent.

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
    [string]$ExploitDbPath,
    [switch]$UpdateIntelligence,
    [string]$PackageBaselinePath,
    [string]$WritePackageBaselinePath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'

if($PSVersionTable.PSVersion.Major -lt 7){
    throw "DriverRiskScout 3.1.0 requires PowerShell 7.x (pwsh.exe). Detected: $($PSVersionTable.PSVersion)"
}

$ToolVersion='3.1.0'
$moduleDir=Join-Path $PSScriptRoot 'Modules'
foreach($m in @('Common','SecurityProducts','AppControl','Provenance','State','CollectorClient','Wazuh','Reporting','Timeline','Exploitability','ExploitIntel','Applicability','Intelligence','PolicySimulation','DriverLineage','SignerIntel','PackageIntelligence','CodeIntegrityDecision','Remediation','EvidenceGraph','Sigma','Investigation','LabValidation')){
    Import-Module (Join-Path $moduleDir "$m.psm1") -Force -DisableNameChecking
}
Import-Module (Join-Path $moduleDir 'RiskEngine.psm1') -Force -DisableNameChecking

$config=Get-DRSConfig $ConfigPath
if($Mode){$config.Mode=$Mode}
if($EnableDeviceAclProbe){$config.Scan.EnableDeviceAclProbe=$true}
if($EnableExploitIntel){$config.Scan.EnableExploitIntel=$true}
if($GenerateSigmaRules){$config.Scan.GenerateSigmaRules=$true}
if($ExploitDbPath){$config.Scan.ExploitDbPath=$ExploitDbPath}
if($PackageBaselinePath){$config.PackageIntelligence.GoldenBaselinePath=$PackageBaselinePath}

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
Write-DRSLog -LogPath $logPath -Message "DriverRiskScout $ToolVersion starting" -Data @{scan_id=$scanId;mode=$config.Mode;pwsh=[string]$PSVersionTable.PSVersion;script=$PSCommandPath}
Write-Host "DriverRiskScout version: $ToolVersion" -ForegroundColor Cyan
Write-Host "DriverRiskScout script:  $PSCommandPath" -ForegroundColor DarkGray

try{
    $collectorDeliveryFailed=$false
    if([bool]$config.Collector.Enabled -and [bool]$config.Collector.RetrySpoolBeforeScan){
        $spoolResults=@(Send-DRSPendingSpool -Config $config -SpoolRoot $spoolRoot -LogPath $logPath)
        if($spoolResults.Count){Write-DRSLog -LogPath $logPath -Message "Retried pending collector spool" -Data @{items=$spoolResults.Count}}
    }

    # Unified intelligence snapshot. Updates are best-effort and never block an offline scan.
    $intelligence=$null
    if([bool]$config.Intelligence.Enabled){
        Write-DRSLog -LogPath $logPath -Message 'Preparing intelligence snapshot'
        $intelligence=Update-DRSIntelligence -Config $config -CacheRoot $cacheRoot -NoNetwork:$NoNetwork -Force:$UpdateIntelligence -LogPath $logPath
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
    if($intelligence){
        if($intelligence.LolDriversPath){$coreArgs.LolDriversJson=[string]$intelligence.LolDriversPath}
        # Preserve a real local-vs-latest coverage comparison. Prefer the local Windows
        # example policy as the core source; the latest Microsoft package is evaluated
        # separately by the 3.0 coverage analyzer.
        if($intelligence.LocalMicrosoftBlocklistXml){$coreArgs.MicrosoftBlocklistXml=[string]$intelligence.LocalMicrosoftBlocklistXml}
        elseif($intelligence.MicrosoftBlocklistXml){$coreArgs.MicrosoftBlocklistXml=[string]$intelligence.MicrosoftBlocklistXml}
    }
    if([string]$config.Scan.YaraExecutable){$coreArgs.YaraExecutable=[string]$config.Scan.YaraExecutable}
    if(Test-Path $previousBaseline -PathType Leaf){$coreArgs.CompareBaseline=$previousBaseline}

    Write-DRSLog -LogPath $logPath -Message 'Running kernel-driver core assessment'
    & $core @coreArgs

    $coreReportPath=Join-Path $OutputDirectory 'report.json'
    if(-not (Test-Path $coreReportPath)){throw 'Core report.json was not produced.'}
    $coreReport=Get-Content $coreReportPath -Raw|ConvertFrom-Json -Depth 50
    $inventory=@(Import-Csv (Join-Path $OutputDirectory 'driver-inventory.csv'))
    $coreFindings=@($coreReport.Findings | Where-Object { $null -ne $_ })
    Write-DRSLog -LogPath $logPath -Message 'Core findings loaded' -Data @{findings=@($coreFindings).Count;inventory=@($inventory).Count}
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

    # Driver Package Intelligence: structured PnPUtil + INF/CAT + PnP device mapping.
    # Read-only: no package is added, removed or modified.
    $packageInventory=[pscustomobject]@{Available=$false;PnPUtilXml='';Error='Disabled';Packages=@();Devices=@();DeviceProblems=@();TrustGraphs=@()}
    $driverPackages=@()
    $deviceProblems=@()
    $packageTrustGraphs=@()
    $packageBaselineChanges=@()
    $codeIntegrityDecisions=@(New-DRSCodeIntegrityDecisions -Events @($ciEvents))
    if([bool]$config.PackageIntelligence.Enabled){
        Write-DRSLog -LogPath $logPath -Message 'Collecting driver package intelligence'
        $packageInventory=New-DRSDriverPackageInventory -OutputDirectory $OutputDirectory -DriverInventory @($inventory) `
            -EnableCatalogMembershipVerification ([bool]$config.PackageIntelligence.EnableCatalogMembershipVerification) `
            -MaxCatalogFilesToVerify ([int]$config.PackageIntelligence.MaxCatalogFilesToVerify) `
            -MaxPackageFilesToHash ([int]$config.PackageIntelligence.MaxPackageFilesToHash) `
            -EnableDismMetadata ([bool]$config.PackageIntelligence.EnableDismMetadata)
        $driverPackages=@(Add-DRSCodeIntegrityContextToPackages -Packages @($packageInventory.Packages) -Decisions @($codeIntegrityDecisions))
        $deviceProblems=@($packageInventory.DeviceProblems)
        $packageTrustGraphs=@($packageInventory.TrustGraphs)
        $inventory=@(Add-DRSPackageContextToInventory -Inventory @($inventory) -Packages @($driverPackages))

        $golden=[string]$config.PackageIntelligence.GoldenBaselinePath
        if($golden){
            $packageBaselineChanges=@(Compare-DRSPackageBaseline -Packages @($driverPackages) -BaselinePath $golden)
        }
        if($WritePackageBaselinePath){
            Save-DRSPackageBaseline -Packages @($driverPackages) -Path $WritePackageBaselinePath|Out-Null
            Write-DRSLog -LogPath $logPath -Message 'Explicit golden package baseline written' -Data @{path=$WritePackageBaselinePath;packages=@($driverPackages).Count}
        }
    }

    $driverPackages|Select-Object PublishedName,OriginalName,ProviderName,ClassName,ClassGuid,DriverVersion,DriverDate,SignerName,DriverStorePath,InfPath,InfSHA256,CatalogFile,CatalogPath,CatalogSHA256,CatalogSignatureStatus,CatalogSigner,CatalogThumbprint,CatalogMembershipVerification,TrustStatus,DevicesCount,StartedDevices,Unused,DeviceProblems,BootCritical,Inbox,HardwareExposureScore,HardwareExposureLevel,RunningDriverFiles,PackageFingerprint,FingerprintCompleteness,FingerprintFileCount,PackageScope,UnusedAssessment,CodeIntegrityDecisionCount,CodeIntegrityBlockOrAuditCount,CodeIntegrityLastDecision|`
        Export-Csv (Join-Path $OutputDirectory 'driver-packages.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($driverPackages) -Depth 40|Set-Content (Join-Path $OutputDirectory 'driver-packages.json') -Encoding UTF8
    $deviceProblems|Export-Csv (Join-Path $OutputDirectory 'device-problems.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($deviceProblems) -Depth 20|Set-Content (Join-Path $OutputDirectory 'device-problems.json') -Encoding UTF8
    $codeIntegrityDecisions|Export-Csv (Join-Path $OutputDirectory 'code-integrity-decisions.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($codeIntegrityDecisions) -Depth 20|Set-Content (Join-Path $OutputDirectory 'code-integrity-decisions.json') -Encoding UTF8
    ConvertTo-Json -InputObject @($packageTrustGraphs) -Depth 40|Set-Content (Join-Path $OutputDirectory 'package-trust-graph.json') -Encoding UTF8
    $packageBaselineChanges|Export-Csv (Join-Path $OutputDirectory 'package-baseline-diff.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($packageBaselineChanges) -Depth 20|Set-Content (Join-Path $OutputDirectory 'package-baseline-diff.json') -Encoding UTF8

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
    $enrichedFindings=@(Add-DRSExplainableRisk -Findings @($coreFindings) -Protection $coreReport.Protection -AppControl $appControl -CodeIntegrityEvents @($ciEvents) -ProvenanceByPath $provByPath)
    $enrichedFindings=@($enrichedFindings | Where-Object { $null -ne $_ })
    if([bool]$config.PackageIntelligence.Enabled){
        $enrichedFindings=@(Add-DRSPackageContextToFindings -Findings @($enrichedFindings) -Packages @($driverPackages))
    }
    $findingCount=@($enrichedFindings).Count
    Write-DRSLog -LogPath $logPath -Message 'Explainable risk enrichment completed' -Data @{findings=$findingCount}

    # Exploitability / reachability / privilege-impact assessment.
    # Detection-only: no driver is loaded, exploited or sent IOCTLs.
    if($findingCount -gt 0){
        $exploitability=@(Add-DRSExploitabilityAssessment -Findings @($enrichedFindings) -Protection $coreReport.Protection -AppControl $appControl -PolicyPath (Join-Path $PSScriptRoot 'profiles\exploitability-policy.json'))
    } else {
        $exploitability=@()
        Write-DRSLog -LogPath $logPath -Message 'Exploitability assessment skipped: no prioritized findings'
    }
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

        # CVE Applicability Engine: converts filename-only research mappings into
        # Confirmed / Affected / ResearchLead / NotAffected / StaleMapping.
        if([bool]$config.Scan.EnableCveApplicability){
            $appDbPath=Resolve-DRSApplicabilityDbPath -Path ([string]$config.Scan.CveApplicabilityDbPath) -AgentRoot $PSScriptRoot
            Write-DRSLog -LogPath $logPath -Message 'Evaluating CVE applicability' -Data @{database=$appDbPath;leads=@($exploitInventoryLeads).Count;online=[bool]$config.Scan.EnableCveApplicabilityOnline}
            $exploitInventoryLeads=@(Add-DRSCveApplicabilityToInventoryLeads -Leads @($exploitInventoryLeads) -HostReport $coreReport.Host `
                -DatabasePath $appDbPath -Findings @($enrichedFindings) -CacheRoot $cacheRoot `
                -EnableOnline ([bool]$config.Scan.EnableCveApplicabilityOnline) -NoNetwork:$NoNetwork)
        } else {
            foreach($lead in @($exploitInventoryLeads)){
                $reason='CVE applicability engine disabled; filename/CVE mapping remains unresolved.'
                $lead|Add-Member -NotePropertyName ApplicabilityStatus -NotePropertyValue 'ResearchLead' -Force
                $lead|Add-Member -NotePropertyName ApplicabilityConfidence -NotePropertyValue 'Low' -Force
                $lead|Add-Member -NotePropertyName ApplicabilityReason -NotePropertyValue $reason -Force
                $lead|Add-Member -NotePropertyName MappingStatus -NotePropertyValue 'Unknown' -Force
                $lead|Add-Member -NotePropertyName OfficialTitle -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName CurrentOS -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName CurrentBuild -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName CurrentRelease -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName AffectedRange -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName CisaKev -NotePropertyValue $false -Force
                $lead|Add-Member -NotePropertyName CisaKevDate -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName NvdStatus -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName NvdDescription -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName NvdLastModified -NotePropertyValue '' -Force
                $lead|Add-Member -NotePropertyName Sources -NotePropertyValue @() -Force
                $lead|Add-Member -NotePropertyName Applicability -NotePropertyValue $reason -Force
            }
            Write-DRSLog -LogPath $logPath -Message 'CVE applicability disabled; research mappings remain unresolved' -Data @{leads=@($exploitInventoryLeads).Count}
        }

        $exploitInventoryLeads|Export-Csv (Join-Path $OutputDirectory 'exploit-intel-inventory-leads.csv') -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject @($exploitInventoryLeads) -Depth 30|Set-Content (Join-Path $OutputDirectory 'exploit-intel-inventory-leads.json') -Encoding UTF8
        $exploitInventoryLeads|Select-Object FileName,Path,SHA256,FileVersion,CVE,ApplicabilityStatus,ApplicabilityConfidence,CurrentOS,CurrentBuild,AffectedRange,CisaKev,MappingStatus,ApplicabilityReason|`
            Export-Csv (Join-Path $OutputDirectory 'cve-applicability.csv') -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject @($exploitInventoryLeads|Select-Object FileName,Path,SHA256,FileVersion,CVE,ApplicabilityStatus,ApplicabilityConfidence,CurrentOS,CurrentBuild,AffectedRange,CisaKev,CisaKevDate,MappingStatus,OfficialTitle,NvdStatus,NvdDescription,NvdLastModified,ApplicabilityReason,Sources) -Depth 30|`
            Set-Content (Join-Path $OutputDirectory 'cve-applicability.json') -Encoding UTF8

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

    # Live intelligence overlay: CISA KEV, latest LOLDrivers and Microsoft blocklist coverage.
    $liveLolMatches=@()
    $blocklistCoverage=[pscustomobject]@{GapAssessmentAvailable=$false;ComparisonMode='Unavailable';LatestAvailable=$false;LatestExactHashes=0;CoreExactHashes=0;InstalledLatestMatches=0;CoverageGapCandidates=0;Matches=@();Gaps=@();FetchedAt='';CacheAgeDays=$null;LatestPolicyVersion='';CoreSource=''}
    if($intelligence){
        if([bool]$config.Intelligence.EnableKev -and $intelligence.Kev.Count -gt 0){
            $enrichedFindings=@(Add-DRSKevIntelligence -Objects @($enrichedFindings) -KevIndex $intelligence.Kev)
            $exploitInventoryLeads=@(Add-DRSKevIntelligence -Objects @($exploitInventoryLeads) -KevIndex $intelligence.Kev)
        } else {
            foreach($f in @($enrichedFindings)){$f|Add-Member -NotePropertyName CisaKevLive -NotePropertyValue $false -Force;$f|Add-Member -NotePropertyName CisaKevCves -NotePropertyValue @() -Force;$f|Add-Member -NotePropertyName CisaKevDetails -NotePropertyValue @() -Force}
        }
        $liveLolMatches=@(Get-DRSLiveLolDriverMatches -Inventory @($inventory) -LolIndex $intelligence.LolDrivers)
        if([bool]$config.Intelligence.EnableMicrosoftCoverage){
            $blocklistCoverage=Get-DRSBlocklistCoverage -Inventory @($inventory) -CoreReport $coreReport -IntelSnapshot $intelligence
        }
    }

    if($exploitInventoryLeads.Count -gt 0){
        $exploitInventoryLeads|Select-Object FileName,Path,SHA256,FileVersion,CVE,ApplicabilityStatus,ApplicabilityConfidence,CurrentOS,CurrentBuild,AffectedRange,CisaKev,CisaKevLive,CisaKevCves,MappingStatus,ApplicabilityReason|`
            Export-Csv (Join-Path $OutputDirectory 'cve-applicability.csv') -NoTypeInformation -Encoding UTF8
        ConvertTo-Json -InputObject @($exploitInventoryLeads) -Depth 40|Set-Content (Join-Path $OutputDirectory 'cve-applicability.json') -Encoding UTF8
    }

    if($intelligence){
        $intelligence.Manifest|ConvertTo-Json -Depth 30|Set-Content (Join-Path $OutputDirectory 'intelligence-manifest.json') -Encoding UTF8
    }

    $policySimulation=@()
    if([bool]$config.Intelligence.EnablePolicySimulation){
        $policySimulation=@(New-DRSPolicySimulation -Inventory @($inventory) -Protection $coreReport.Protection -AppControl $appControl -BlocklistCoverage $blocklistCoverage)
    }

    # First/last seen + change detection
    $history=Update-DRSFileHistory -Inventory $inventory -HistoryPath (Join-Path $stateRoot 'file-history.json') -SuppressInitialChangeEvents ([bool]$config.State.SuppressInitialChangeEvents)
    $protectionChanges=@(Compare-DRSProtectionState -Current $coreReport.Protection -StatePath (Join-Path $stateRoot 'protection-state.json'))
    $securityProductChanges=@(Compare-DRSSecurityProductState -Products $security.Products -StatePath (Join-Path $stateRoot 'security-products-state.json') -SuppressInitialChangeEvents ([bool]$config.State.SuppressInitialChangeEvents))
    $timeline=@(New-DRSDriverTimeline -OutputDirectory $OutputDirectory)
    $timeline|Export-Csv (Join-Path $OutputDirectory 'driver-timeline.csv') -NoTypeInformation -Encoding UTF8
    $enrichedFindings=@(Add-DRSTimelineContextToFindings -Findings @($enrichedFindings) -Timeline @($timeline))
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
    if($findingCount -gt 0){
        $investigations=@(New-DRSInvestigationRecords -Findings @($enrichedFindings) -Protection $coreReport.Protection -AppControl $appControl)
    } else {
        $investigations=@()
        Write-DRSLog -LogPath $logPath -Message 'Investigation records skipped: no prioritized findings'
    }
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
    if($findingCount -gt 0){
        $labValidation=@(New-DRSLabValidationRecords -Findings @($enrichedFindings) -Protection $coreReport.Protection -AppControl $appControl `
            -CodeIntegrityEvents @($ciEvents) -DriverInstallEvents @($driverInstallEvents) -SysmonDriverEvents @($sysmonDriverEvents))
    } else {
        $labValidation=@()
        Write-DRSLog -LogPath $logPath -Message 'Lab validation skipped: no prioritized findings'
    }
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

    # Driver lineage, signer correlation, remediation planning and evidence graph.
    $driverLineage=@()
    if([bool]$config.Intelligence.EnableDriverLineage){
        $driverLineage=@(New-DRSDriverLineage -Inventory @($inventory) -LatestBlockMatches @($blocklistCoverage.Matches))
    }
    $signerIntel=@()
    if([bool]$config.Intelligence.EnableSignerIntelligence){
        $signerIntel=@(New-DRSSignerIntelligence -Inventory @($inventory) -LatestBlockMatches @($blocklistCoverage.Matches))
        $enrichedFindings=@(Add-DRSSignerContextToFindings -Findings @($enrichedFindings) -SignerIntel @($signerIntel))
    }
    $remediationPlan=@()
    if([bool]$config.Intelligence.EnableRemediationPlanner){
        $remediationPlan=@(New-DRSRemediationPlan -Findings @($enrichedFindings) -Applicability @($exploitInventoryLeads) -PolicySimulation @($policySimulation) -Lineages @($driverLineage))
        if([bool]$config.PackageIntelligence.Enabled){
            $packageActions=@(New-DRSPackageRemediationActions -Packages @($driverPackages) -DeviceProblems @($deviceProblems) -BaselineChanges @($packageBaselineChanges))
            $remediationPlan=@($remediationPlan)+@($packageActions)
        }
    }
    $evidenceGraphs=@()
    if([bool]$config.Intelligence.EnableEvidenceGraph){
        $evidenceGraphs=@(New-DRSEvidenceGraph -Findings @($enrichedFindings) -Timeline @($timeline))
    }

    if([bool]$config.PackageIntelligence.Enabled){
        $packageTrustGraphs=@($driverPackages|ForEach-Object{New-DRSPackageTrustGraph $_})
        ConvertTo-Json -InputObject @($packageTrustGraphs) -Depth 40|Set-Content (Join-Path $OutputDirectory 'package-trust-graph.json') -Encoding UTF8
    }

    $driverLineage|Export-Csv (Join-Path $OutputDirectory 'driver-lineage.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($driverLineage) -Depth 20|Set-Content (Join-Path $OutputDirectory 'driver-lineage.json') -Encoding UTF8
    $signerIntel|Export-Csv (Join-Path $OutputDirectory 'signer-intelligence.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($signerIntel) -Depth 20|Set-Content (Join-Path $OutputDirectory 'signer-intelligence.json') -Encoding UTF8
    $policySimulation|Export-Csv (Join-Path $OutputDirectory 'policy-simulation.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($policySimulation) -Depth 20|Set-Content (Join-Path $OutputDirectory 'policy-simulation.json') -Encoding UTF8
    $remediationPlan|Select-Object ItemType,Driver,Path,SHA256,CVE,Priority,Urgency,ActionType,RebootLikely,BusinessImpact,Summary|Export-Csv (Join-Path $OutputDirectory 'remediation-plan.csv') -NoTypeInformation -Encoding UTF8
    ConvertTo-Json -InputObject @($remediationPlan) -Depth 30|Set-Content (Join-Path $OutputDirectory 'remediation-plan.json') -Encoding UTF8
    ConvertTo-Json -InputObject @($evidenceGraphs) -Depth 30|Set-Content (Join-Path $OutputDirectory 'evidence-graph.json') -Encoding UTF8
    $liveLolMatches|Export-Csv (Join-Path $OutputDirectory 'live-loldrivers-matches.csv') -NoTypeInformation -Encoding UTF8
    @($blocklistCoverage.Gaps)|Export-Csv (Join-Path $OutputDirectory 'microsoft-blocklist-coverage-gaps.csv') -NoTypeInformation -Encoding UTF8

    foreach($f in $enrichedFindings){
        if($null -eq $f.PSObject.Properties['InvestigationPage']){
            $f|Add-Member -NotePropertyName InvestigationPage -NotePropertyValue '' -Force
        }
    }
    if([bool]$config.Investigation.GenerateDetailPages -and $findingCount -gt 0){
        $investigationDir=Join-Path $OutputDirectory 'investigations'
        New-DRSInvestigationPages -Findings @($enrichedFindings) -Directory $investigationDir -ToolVersion $ToolVersion -Protection $coreReport.Protection -AppControl $appControl
    } elseif([bool]$config.Investigation.GenerateDetailPages) {
        Write-DRSLog -LogPath $logPath -Message 'Investigation detail pages skipped: no prioritized findings'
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
        if($findingCount -gt 0){
            Write-DRSLog -LogPath $logPath -Message 'Generating Sigma detection rules'
            $sigmaResult=New-DRSSigmaRules -Findings @($enrichedFindings) -OutputDirectory $OutputDirectory -ToolVersion $ToolVersion
        } else {
            $sigmaDir=Join-Path $OutputDirectory 'sigma-rules'
            New-Item -ItemType Directory -Path $sigmaDir -Force -ErrorAction SilentlyContinue|Out-Null
            $sigmaResult=[pscustomobject]@{RulesGenerated=0;OutputDirectory=$sigmaDir;Rules=@()}
            Write-DRSLog -LogPath $logPath -Message 'Sigma generation completed: no prioritized findings' -Data @{rules=0}
        }
    }

    $medium=@($enrichedFindings|Where-Object Priority -eq 'Medium').Count
    $high=@($enrichedFindings|Where-Object Priority -eq 'High').Count
    $critical=@($enrichedFindings|Where-Object Priority -eq 'Critical').Count
    $known=@($enrichedFindings|Where-Object Classification -eq 'Known').Count
    $suspicious=@($enrichedFindings|Where-Object Classification -eq 'Suspicious').Count

    $report=[ordered]@{
        schema_version='3.1'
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
            applicability_confirmed=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Confirmed').Count;
            applicability_affected=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Affected').Count;
            applicability_research_leads=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'ResearchLead').Count;
            applicability_not_affected=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'NotAffected').Count;
            applicability_stale_mappings=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'StaleMapping').Count;
            driver_changes=@($history.Changes).Count;protection_changes=$protectionChanges.Count;security_product_changes=$securityProductChanges.Count;timeline_events=$timeline.Count;
            cisa_kev_findings=@($enrichedFindings|Where-Object CisaKevLive).Count;
            live_loldrivers_matches=@($liveLolMatches).Count;
            latest_ms_blocklist_matches=[int]$blocklistCoverage.InstalledLatestMatches;
            ms_blocklist_coverage_gaps=[int]$blocklistCoverage.CoverageGapCandidates;
            policy_gaps=@($policySimulation|Where-Object PolicyGap).Count;
            lineage_groups=@($driverLineage).Count;
            lineage_vulnerable_history=@($driverLineage|Where-Object OlderVulnerableCopies -gt 0).Count;
            signer_elevated=@($signerIntel|Where-Object {$_.LocalSignerRisk -in @('High','Elevated')}).Count;
            driver_packages=@($driverPackages).Count;
            unused_driver_packages=@($driverPackages|Where-Object Unused).Count;
            package_trust_issues=@($driverPackages|Where-Object {$_.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')}).Count;
            device_problems=@($deviceProblems).Count;
            package_baseline_changes=@($packageBaselineChanges).Count;
            hardware_exposure_high=@($driverPackages|Where-Object HardwareExposureScore -ge 60).Count;
            code_integrity_blocks=@($codeIntegrityDecisions|Where-Object {$_.Decision -in @('BlockedOrSignatureFailure','AuditWouldBlock')}).Count;
            remediation_actions=@($remediationPlan).Count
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
            unresolved_research_leads=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'ResearchLead').Count
            inventory_research_lead_file='exploit-intel-inventory-leads.csv'
            applicability_file='cve-applicability.csv'
            inventory_leads=@($exploitInventoryLeads|Select-Object -First 200)
        }
        cve_applicability=[ordered]@{
            enabled=[bool]$config.Scan.EnableCveApplicability
            online=[bool]$config.Scan.EnableCveApplicabilityOnline
            database=[string]$config.Scan.CveApplicabilityDbPath
            confirmed=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Confirmed').Count
            affected=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Affected').Count
            research_leads=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'ResearchLead').Count
            not_affected=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'NotAffected').Count
            stale_mappings=@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'StaleMapping').Count
            unique_cves=@($exploitInventoryLeads|Where-Object CVE|Select-Object -ExpandProperty CVE -Unique).Count
            file='cve-applicability.csv'
        }
        intelligence=[ordered]@{
            enabled=[bool]$config.Intelligence.Enabled
            root=$(if($intelligence){[string]$intelligence.Root}else{''})
            manifest=$(if($intelligence){$intelligence.Manifest}else{$null})
            kev_entries=$(if($intelligence){[int]$intelligence.Kev.Count}else{0})
            loldrivers_entries=$(if($intelligence){[int]$intelligence.LolDrivers.Entries}else{0})
            loldrivers_samples=$(if($intelligence){[int]$intelligence.LolDrivers.Samples}else{0})
            live_loldrivers_matches=@($liveLolMatches)
            microsoft_blocklist=$blocklistCoverage
        }
        policy_simulation=[ordered]@{rows=@($policySimulation);gaps=@($policySimulation|Where-Object PolicyGap).Count;file='policy-simulation.csv'}
        driver_lineage=[ordered]@{rows=@($driverLineage);groups=@($driverLineage).Count;historical_vulnerable=@($driverLineage|Where-Object OlderVulnerableCopies -gt 0).Count;file='driver-lineage.csv'}
        signer_intelligence=[ordered]@{rows=@($signerIntel);elevated=@($signerIntel|Where-Object {$_.LocalSignerRisk -in @('High','Elevated')}).Count;file='signer-intelligence.csv'}
        package_intelligence=[ordered]@{
            enabled=[bool]$config.PackageIntelligence.Enabled
            available=[bool]$packageInventory.Available
            error=[string]$packageInventory.Error
            scope=[string](Get-DRSPackageProp $packageInventory 'Scope' '')
            pnputil_xml=[string]$packageInventory.PnPUtilXml
            packages=@($driverPackages)
            package_count=@($driverPackages).Count
            unused_count=@($driverPackages|Where-Object Unused).Count
            trust_issue_count=@($driverPackages|Where-Object {$_.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')}).Count
            high_hardware_exposure=@($driverPackages|Where-Object HardwareExposureScore -ge 60).Count
            device_problems=@($deviceProblems)
            device_problem_count=@($deviceProblems).Count
            code_integrity_decisions=@($codeIntegrityDecisions)
            code_integrity_block_count=@($codeIntegrityDecisions|Where-Object {$_.Decision -in @('BlockedOrSignatureFailure','AuditWouldBlock')}).Count
            baseline_path=[string]$config.PackageIntelligence.GoldenBaselinePath
            baseline_changes=@($packageBaselineChanges)
            baseline_change_count=@($packageBaselineChanges).Count
            trust_graphs=@($packageTrustGraphs)
            files=[ordered]@{
                packages='driver-packages.csv'
                device_problems='device-problems.csv'
                code_integrity='code-integrity-decisions.csv'
                baseline_diff='package-baseline-diff.csv'
                trust_graph='package-trust-graph.json'
            }
        }
        remediation=[ordered]@{actions=@($remediationPlan);count=@($remediationPlan).Count;file='remediation-plan.csv'}
        evidence_graph=[ordered]@{graphs=@($evidenceGraphs);count=@($evidenceGraphs).Count;file='evidence-graph.json'}
        timeline=[ordered]@{events=@($timeline);count=@($timeline).Count;loads=@($timeline|Where-Object Type -eq 'driver_loaded').Count;file='driver-timeline.csv'}
        sigma_rules=$(if($sigmaResult){[ordered]@{generated=$sigmaResult.RulesGenerated;directory=$sigmaResult.OutputDirectory;rules=$sigmaResult.Rules}}else{$null})
    }

    $reportPath=Join-Path $OutputDirectory 'report-v3.1.json'
    $report|ConvertTo-Json -Depth 80|Set-Content $reportPath -Encoding UTF8
    Copy-Item $reportPath (Join-Path $OutputDirectory 'report-v3.json') -Force
    Copy-Item $reportPath (Join-Path $OutputDirectory 'report-v2.json') -Force

    if([bool]$config.Output.Html){
        $htmlV31=Join-Path $OutputDirectory 'DriverRiskScout-v3.1-report.html'
        New-DRSV2HtmlReport -Report $report -Path $htmlV31
        Copy-Item $htmlV31 (Join-Path $OutputDirectory 'DriverRiskScout-v3-report.html') -Force
        Copy-Item $htmlV31 (Join-Path $OutputDirectory 'DriverRiskScout-v2-report.html') -Force
    }

    $wazuhEvents=@(New-DRSWazuhEvents -ReportV2 $report)
    if([bool]$config.Wazuh.Enabled){
        Write-DRSWazuhNdjson -Events $wazuhEvents -Path ([string]$config.Wazuh.OutputPath)
        $wazuhV3=Join-Path $OutputDirectory 'wazuh-v3.ndjson'
        Write-DRSWazuhNdjson -Events $wazuhEvents -Path $wazuhV3
        Copy-Item $wazuhV3 (Join-Path $OutputDirectory 'wazuh-v2.ndjson') -Force
    }

    # Agent/collector payload
    $payload=[ordered]@{
        schema_version='3.1'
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
    Write-Host "=== DriverRiskScout 3.1.0 Summary ===" -ForegroundColor Cyan
    Write-Host "Host:              $($report.host.computer_name)"
    Write-Host "Files:             $($report.statistics.files)"
    Write-Host "Known:             $known"
    Write-Host "Critical / High:   $critical / $high"
    Write-Host "Medium:            $medium"
    Write-Host "Exploitability >=70:$(@($enrichedFindings|Where-Object {$_.CurrentExploitabilityScore -ge 70}).Count)"
    Write-Host "PrivEsc score >=70:$(@($enrichedFindings|Where-Object {$_.PrivilegeEscalationScore -ge 70}).Count)"
    Write-Host "Exploit Intel:     $(@($enrichedFindings|Where-Object {$_.ExploitIntelMatchCount -gt 0}).Count) finding(s)"
    Write-Host "Public PoC refs:   $(@($enrichedFindings|Where-Object {$_.HasPublicPoCReference}).Count)"
    Write-Host "Research mappings: $(@($exploitInventoryLeads).Count)"
    Write-Host "  Confirmed:       $(@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Confirmed').Count)"
    Write-Host "  Affected:        $(@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'Affected').Count)"
    Write-Host "  Research leads:  $(@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'ResearchLead').Count)"
    Write-Host "  Not affected:    $(@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'NotAffected').Count)"
    Write-Host "  Stale mappings:  $(@($exploitInventoryLeads|Where-Object ApplicabilityStatus -eq 'StaleMapping').Count)"
    Write-Host "Live LOLDrivers:    $(@($liveLolMatches).Count) exact installed match(es)"
    Write-Host "CISA KEV findings:  $(@($enrichedFindings|Where-Object CisaKevLive).Count)"
    Write-Host "MS policy gaps:     $([int]$blocklistCoverage.CoverageGapCandidates)"
    Write-Host "Lineage alerts:     $(@($driverLineage|Where-Object OlderVulnerableCopies -gt 0).Count)"
    Write-Host "Driver packages:     $(@($driverPackages).Count)"
    Write-Host "Unused packages:     $(@($driverPackages|Where-Object Unused).Count)"
    Write-Host "Package trust issues:$(@($driverPackages|Where-Object {$_.TrustStatus -in @('CatalogMissing','CatalogSignatureIssue','CatalogMembershipFailure')}).Count)"
    Write-Host "Device problems:     $(@($deviceProblems).Count)"
    Write-Host "Package drift:       $(@($packageBaselineChanges).Count)"
    Write-Host "Remediation items:  $(@($remediationPlan).Count)"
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
    $errorData=@{
        error=$_.Exception.Message
        stack=$_.ScriptStackTrace
        script=[string]$_.InvocationInfo.ScriptName
        line=[int]$_.InvocationInfo.ScriptLineNumber
        position=[string]$_.InvocationInfo.PositionMessage
        command=[string]$_.InvocationInfo.MyCommand
        version=$ToolVersion
        entry_script=$PSCommandPath
    }
    try{Write-DRSLog -LogPath $logPath -Level ERROR -Message 'DriverRiskScout failed' -Data $errorData}catch{}
    Write-Host "" 
    Write-Host "[ERROR] DriverRiskScout $ToolVersion failed" -ForegroundColor Red
    Write-Host "Entry script: $PSCommandPath" -ForegroundColor DarkYellow
    Write-Host "Origin:       $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)" -ForegroundColor DarkYellow
    Write-Host "Command:      $($_.InvocationInfo.MyCommand)" -ForegroundColor DarkYellow
    Write-Host "Message:      $($_.Exception.Message)" -ForegroundColor Red
    if($_.ScriptStackTrace){Write-Host "Stack:        $($_.ScriptStackTrace)" -ForegroundColor DarkYellow}
    Write-Error $_
    exit [int]$config.ExitCodes.Error
}
