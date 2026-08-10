$ErrorActionPreference='Stop'
$failed=$false

if($PSVersionTable.PSVersion.Major -lt 7){
    Write-Host "PowerShell 7 required; detected $($PSVersionTable.PSVersion)" -ForegroundColor Red
    exit 1
}

$files=@(
  "$PSScriptRoot\DriverRiskScout.ps1",
  "$PSScriptRoot\Core\DriverRiskScout-Core.ps1",
  "$PSScriptRoot\Install-Agent.ps1",
  "$PSScriptRoot\Uninstall-Agent.ps1"
)+@(Get-ChildItem "$PSScriptRoot\Modules" -Filter '*.psm1'|Select-Object -ExpandProperty FullName)

foreach($f in $files){
  $t=$null;$e=$null
  [System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$t,[ref]$e)|Out-Null
  if(@($e).Count){
    $failed=$true
    Write-Host "Parser errors in $f" -ForegroundColor Red
    $e|ForEach-Object{Write-Host ("  Line {0}, column {1}: {2}" -f $_.Extent.StartLineNumber,$_.Extent.StartColumnNumber,$_.Message) -ForegroundColor Red}
  } else {
    Write-Host "Parser OK: $([IO.Path]::GetFileName($f))" -ForegroundColor Green
  }
}

foreach($j in @(
  "$PSScriptRoot\config\config.example.json",
  "$PSScriptRoot\profiles\known-byovd.json",
  "$PSScriptRoot\profiles\security-products.json",
  "$PSScriptRoot\profiles\exploitability-policy.json",
  "$PSScriptRoot\profiles\exploit-db.json",
  "$PSScriptRoot\profiles\cve-applicability.json",
  "$PSScriptRoot\config\config.imported-v2.3.0.json",
  "$PSScriptRoot\Core\profiles\known-byovd.json"
)){
  try{
    $o=Get-Content $j -Raw|ConvertFrom-Json -AsHashtable -Depth 50
    Write-Host "JSON OK: $([IO.Path]::GetFileName($j))" -ForegroundColor Green
  }catch{
    $failed=$true
    Write-Host "JSON FAILED: $j - $($_.Exception.Message)" -ForegroundColor Red
  }
}

# Regression fixture for LOLDrivers-style case-distinct JSON keys.
# Wrap pipeline output in @() because PowerShell enumerates a single-element JSON
# array and would otherwise assign the one hashtable directly to $fixture.
try{
  $fixture=@('[{"init":"lower","INIT":"upper","page":1,"PAGE":2}]'|ConvertFrom-Json -AsHashtable)
  if($fixture.Count -ne 1){throw "Expected one fixture record, got $($fixture.Count)."}
  $row=$fixture[0]
  if($null -eq $row){throw 'Fixture record is null.'}
  if(-not ($row -is [System.Collections.IDictionary])){throw "Fixture record has unexpected type: $($row.GetType().FullName)"}
  if($row['init'] -ne 'lower' -or $row['INIT'] -ne 'upper'){throw 'Case-distinct JSON keys were not preserved.'}
  if($row['page'] -ne 1 -or $row['PAGE'] -ne 2){throw 'Second case-distinct JSON key pair was not preserved.'}
  Write-Host 'JSON case-collision regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "JSON case-collision regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

# Module/config smoke test without scanning.
try{
  Import-Module "$PSScriptRoot\Modules\Common.psm1" -Force -DisableNameChecking
  $cfg=Get-DRSConfig "$PSScriptRoot\config\config.example.json"
  if([int]$cfg.Performance.MaxParallelism -lt 1){throw 'Invalid MaxParallelism'}
  if(-not $cfg.State.Root){throw 'State.Root missing'}
  Write-Host 'Common/config smoke test: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "Common/config smoke test FAILED: $($_.Exception.Message)" -ForegroundColor Red
}


# PowerShell 7.6 generic-list regression guard.
try{
  $genericList=[System.Collections.Generic.List[object]]::new()
  $genericList.Add([pscustomobject]@{Value=1})|Out-Null
  $genericArray=$genericList.ToArray()
  if($genericArray.Count -ne 1 -or $genericArray[0].Value -ne 1){throw 'Generic List[object] conversion failed'}
  Write-Host 'Generic List[object] regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "Generic List[object] regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

# Exploit Intelligence hashtable-access regression.
try{
  Import-Module "$PSScriptRoot\Modules\ExploitIntel.psm1" -Force -DisableNameChecking
  $rawRecord=@(
    Get-Content "$PSScriptRoot\profiles\exploit-db.json" -Raw |
      ConvertFrom-Json -AsHashtable -Depth 30
  ) | Select-Object -First 1

  $rawCve=Get-DRSExploitProperty $rawRecord 'CVE' ''
  $rawDrivers=@(Get-DRSExploitProperty $rawRecord 'AffectedDrivers' @())

  if([string]::IsNullOrWhiteSpace([string]$rawCve)){throw 'Raw hashtable CVE lookup returned empty'}
  if($rawDrivers.Count -lt 1){throw 'Raw hashtable AffectedDrivers lookup returned empty'}

  $imported=@(Import-DRSExploitDatabase -Path "$PSScriptRoot\profiles\exploit-db.json")
  if($imported.Count -lt 1){throw 'Exploit database import returned zero records'}
  $afdEntry=@($imported|Where-Object { @($_.AffectedDrivers) -contains 'afd.sys' }|Select-Object -First 1)
  if($afdEntry.Count -ne 1){throw 'Imported exploit DB does not contain afd.sys mapping'}
  if($afdEntry[0].CVE -ne 'CVE-2023-21768'){throw "afd.sys maps to unexpected CVE: $($afdEntry[0].CVE)"}

  Write-Host 'Exploit Intelligence hashtable regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "Exploit Intelligence hashtable regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

# PowerShell automatic $Matches collision regression.
try{
  Import-Module "$PSScriptRoot\Modules\ExploitIntel.psm1" -Force -DisableNameChecking
  $researchRecords=@(
    [pscustomobject]@{
      CVE='CVE-2023-21768'
      Url='https://example.invalid/research'
      Type='Local-Privilege-Escalation'
      CVSS=7.8
      SourceVerifiedFlag=$true
    }
  )
  $score=Get-DRSResearchMaturityScore -ResearchRecords $researchRecords

  # Trigger PowerShell's automatic regex $Matches variable deliberately.
  $null=('Local-Privilege-Escalation' -match 'Privilege')
  if($Matches -isnot [System.Collections.IDictionary]){
    throw 'PowerShell automatic $Matches variable was not created as expected'
  }

  # The research array must remain independent of the automatic $Matches variable.
  if($researchRecords.Count -ne 1 -or $researchRecords[0].CVE -ne 'CVE-2023-21768'){
    throw 'Research records were corrupted by automatic $Matches variable'
  }
  if($score -le 0){throw 'Research maturity score regression returned zero'}

  Write-Host 'Automatic $Matches collision regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "Automatic `$Matches collision regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

# Full zero-findings pipeline regression.
try{
  Import-Module "$PSScriptRoot\Modules\RiskEngine.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Exploitability.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Investigation.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\LabValidation.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\ExploitIntel.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Sigma.psm1" -Force -DisableNameChecking

  $emptyProtection=[pscustomobject]@{
    HVCIRegistryEnabled=$false
    VulnerableDriverBlocklistEnabled=$false
  }
  $emptyAppControl=[pscustomobject]@{
    EnforcedCount=0
    Policies=@()
  }

  $risk=@(Add-DRSExplainableRisk -Findings @() -Protection $emptyProtection -AppControl $emptyAppControl -CodeIntegrityEvents @() -ProvenanceByPath @{})
  if($risk.Count -ne 0){throw "RiskEngine returned $($risk.Count) record(s) for empty findings"}

  $expl=@(Add-DRSExploitabilityAssessment -Findings @() -Protection $emptyProtection -AppControl $emptyAppControl -PolicyPath "$PSScriptRoot\profiles\exploitability-policy.json")
  if($expl.Count -ne 0){throw "Exploitability returned $($expl.Count) record(s) for empty findings"}

  $invest=@(New-DRSInvestigationRecords -Findings @() -Protection $emptyProtection -AppControl $emptyAppControl)
  if($invest.Count -ne 0){throw "Investigation returned $($invest.Count) record(s) for empty findings"}

  $lab=@(New-DRSLabValidationRecords -Findings @() -Protection $emptyProtection -AppControl $emptyAppControl -CodeIntegrityEvents @() -DriverInstallEvents @() -SysmonDriverEvents @())
  if($lab.Count -ne 0){throw "LabValidation returned $($lab.Count) record(s) for empty findings"}

  $emptyIntel=@(Add-DRSExploitIntel -Findings @() -DatabasePath "$PSScriptRoot\profiles\exploit-db.json" -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($emptyIntel.Count -ne 0){throw "ExploitIntel returned $($emptyIntel.Count) record(s) for empty findings"}

  $emptySigma=New-DRSSigmaRules -Findings @() -OutputDirectory "$PSScriptRoot\sigma-empty-test" -ToolVersion 'self-test'
  if($emptySigma.RulesGenerated -ne 0){throw "Sigma returned $($emptySigma.RulesGenerated) rule(s) for empty findings"}

  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item "$PSScriptRoot\sigma-empty-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Full zero-findings pipeline regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item "$PSScriptRoot\sigma-empty-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Full zero-findings pipeline regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.InvocationInfo){Write-Host ("  At: " + $_.InvocationInfo.PositionMessage) -ForegroundColor DarkYellow}
  if($_.ScriptStackTrace){Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow}
}

# Zero-findings / clean-host regression.
try{
  Import-Module "$PSScriptRoot\Modules\ExploitIntel.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Sigma.psm1" -Force -DisableNameChecking

  $emptyIntel=@(Add-DRSExploitIntel -Findings @() -DatabasePath "$PSScriptRoot\profiles\exploit-db.json" -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($emptyIntel.Count -ne 0){throw "Expected zero exploit-intel results for zero findings, got $($emptyIntel.Count)"}

  $emptyLeads=@(Get-DRSExploitIntelInventoryLeads -Inventory @() -DatabasePath "$PSScriptRoot\profiles\exploit-db.json")
  if($emptyLeads.Count -ne 0){throw "Expected zero research leads for zero inventory, got $($emptyLeads.Count)"}

  $emptySigma=New-DRSSigmaRules -Findings @() -OutputDirectory "$PSScriptRoot\sigma-empty-test" -ToolVersion 'self-test'
  if($emptySigma.RulesGenerated -ne 0){throw "Expected zero Sigma rules for zero findings, got $($emptySigma.RulesGenerated)"}

  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item "$PSScriptRoot\sigma-empty-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Zero-findings clean-host regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item "$PSScriptRoot\sigma-empty-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Zero-findings clean-host regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.ScriptStackTrace){Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow}
}

# Exploit Intelligence smoke test; local database only, no network.
try{
  Import-Module "$PSScriptRoot\Modules\ExploitIntel.psm1" -Force -DisableNameChecking
  $sample=[pscustomobject]@{
    FileName='afd.sys';Path='C:\Windows\System32\drivers\afd.sys';SHA256=('b'*64);
    CVEs='';CVEList=@()
  }
  $intel=@(Add-DRSExploitIntel -Findings @($sample) -DatabasePath "$PSScriptRoot\profiles\exploit-db.json" -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($intel.Count -ne 1){throw "Expected one exploit-intel result, got $($intel.Count)"}
  $intelRow=$intel[0]
  if($null -eq $intelRow){throw 'Exploit-intel result is null'}
  $intelProps=@($intelRow.PSObject.Properties.Name)
  foreach($required in @('MatchCount','CVEs','ResearchMaturityScore')){
    if($intelProps -notcontains $required){throw "Exploit-intel result missing property '$required'. Properties: $($intelProps -join ', ')"}
  }
  if([int]$intelRow.MatchCount -lt 1){throw 'Expected afd.sys to match bundled exploit DB'}
  if(@($intelRow.CVEs) -notcontains 'CVE-2023-21768'){throw 'Expected CVE-2023-21768 for afd.sys'}
  if([int]$intelRow.ResearchMaturityScore -le 0){throw 'Expected positive ResearchMaturityScore'}
  $leads=@(Get-DRSExploitIntelInventoryLeads -Inventory @([pscustomobject]@{
    FileName='afd.sys';Path='C:\Windows\System32\drivers\afd.sys';SHA256=('b'*64);
    Company='Microsoft';FileVersion='test';State='Running';Running=$true
  }) -DatabasePath "$PSScriptRoot\profiles\exploit-db.json")
  if($leads.Count -lt 1 -or $leads[0].CVE -ne 'CVE-2023-21768'){throw 'Inventory research lead mapping failed'}
  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Exploit Intelligence smoke test: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Exploit Intelligence smoke test FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.InvocationInfo){
    Write-Host ("  At: " + $_.InvocationInfo.PositionMessage) -ForegroundColor DarkYellow
  }
  if($_.ScriptStackTrace){
    Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow
  }
}

# Sigma generator smoke test; produces only a local YAML detection rule.
try{
  Import-Module "$PSScriptRoot\Modules\Sigma.psm1" -Force -DisableNameChecking
  $sample=[pscustomobject]@{
    FileName='afd.sys';SHA256=('b'*64);Classification='Known';Priority='High';
    ExploitIntelMatchCount=1;ExploitIntelCves=@('CVE-2023-21768');
    ExploitIntelReferences=@('https://example.invalid/research')
  }
  $sigma=New-DRSSigmaRules -Findings @($sample) -OutputDirectory "$PSScriptRoot\sigma-test" -ToolVersion 'self-test'
  if($sigma.RulesGenerated -ne 1){throw 'Expected one Sigma rule'}
  $rule=Get-Content $sigma.Rules[0].Path -Raw
  if($rule -notmatch 'EventID: 6'){throw 'Sigma EventID 6 missing'}
  if($rule -notmatch 'afd\.sys'){throw 'Sigma driver filename missing'}
  Remove-Item "$PSScriptRoot\sigma-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Sigma generator smoke test: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item "$PSScriptRoot\sigma-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Sigma generator smoke test FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

# CVE Applicability Engine regression tests; offline/read-only.
try{
  Import-Module "$PSScriptRoot\Modules\Applicability.psm1" -Force -DisableNameChecking
  $appDb="$PSScriptRoot\profiles\cve-applicability.json"

  $host25=[pscustomobject]@{OSCaption='Microsoft Windows 11 Pro';OSVersion='10.0.26200';BuildNumber='26200'}
  $afd=[pscustomobject]@{FileName='afd.sys';Path='C:\Windows\System32\drivers\afd.sys';SHA256=('a'*64);FileVersion='10.0.26200.8875';CVE='CVE-2023-21768';Type='Local-Privilege-Escalation';CVSS=7.8}
  $a=@(Add-DRSCveApplicabilityToInventoryLeads -Leads @($afd) -HostReport $host25 -DatabasePath $appDb -Findings @() -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($a.Count -ne 1 -or $a[0].ApplicabilityStatus -ne 'NotAffected'){throw "Expected afd.sys on Windows 11 build 26200 to be NotAffected, got $($a[0].ApplicabilityStatus)"}

  # Scoped closed-release behavior: Windows 11 25H2 must be NotAffected for
  # CVE-2022-37969, while an uncurated Windows 10 release must not be assumed safe.
  $clfs=[pscustomobject]@{FileName='CLFS.sys';Path='C:\Windows\System32\drivers\CLFS.sys';SHA256=('d'*64);FileVersion='10.0.26200.8875';CVE='CVE-2022-37969';Type='Local-Privilege-Escalation';CVSS=7.8}
  $clfs11=@(Add-DRSCveApplicabilityToInventoryLeads -Leads @($clfs) -HostReport $host25 -DatabasePath $appDb -Findings @() -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($clfs11.Count -ne 1 -or $clfs11[0].ApplicabilityStatus -ne 'NotAffected'){throw "Expected CLFS.sys on Windows 11 build 26200 to be NotAffected, got $($clfs11[0].ApplicabilityStatus)"}

  $dbCheck=Import-DRSApplicabilityDatabase -Path $appDb
  $clfsRule=Get-DRSApplicabilityRule -Database $dbCheck -Cve 'CVE-2022-37969' -Driver 'CLFS.sys'
  $closedFamilies=@(Get-DRSApplicabilityProperty $clfsRule 'ClosedReleaseFamilies' @())
  if($closedFamilies -notcontains 'Windows11'){throw 'CVE-2022-37969 must have Windows11 scoped closed-release behavior'}
  if([bool](Get-DRSApplicabilityProperty $clfsRule 'ClosedReleaseList' $false)){throw 'CVE-2022-37969 must not close all OS families'}

  $tpm=[pscustomobject]@{FileName='tpm.sys';Path='C:\Windows\System32\drivers\tpm.sys';SHA256=('b'*64);FileVersion='10.0.26200.8875';CVE='CVE-2023-29360';Type='Local-Privilege-Escalation';CVSS=7.8}
  $b=@(Add-DRSCveApplicabilityToInventoryLeads -Leads @($tpm) -HostReport $host25 -DatabasePath $appDb -Findings @() -CacheRoot "$PSScriptRoot\state-test" -EnableOnline:$false -NoNetwork)
  if($b.Count -ne 1 -or $b[0].ApplicabilityStatus -ne 'StaleMapping'){throw "Expected tpm.sys/CVE-2023-29360 to be StaleMapping, got $($b[0].ApplicabilityStatus)"}

  $hostOld=[pscustomobject]@{OSCaption='Microsoft Windows 11 Pro';OSVersion='10.0.22000';BuildNumber='22000'}
  $oldAfd=[pscustomobject]@{FileName='afd.sys';Path='C:\Windows\System32\drivers\afd.sys';SHA256=('c'*64);FileVersion='10.0.22000.1000';CVE='CVE-2023-21768';Type='Local-Privilege-Escalation';CVSS=7.8}
  # A registry UBR on the test machine may differ; compare via a mocked HostReport is release-level only.
  $db=Import-DRSApplicabilityDatabase -Path $appDb
  $rule=Get-DRSApplicabilityRule -Database $db -Cve 'CVE-2023-21768' -Driver 'afd.sys'
  if($null -eq $rule){throw 'CVE-2023-21768 applicability rule missing'}
  $rr=@(Get-DRSApplicabilityProperty $rule 'AffectedReleases' @()|Where-Object {[string]$_['Release'] -eq '21H2'}|Select-Object -First 1)
  if($rr.Count -ne 1 -or [string]$rr[0]['FixedBuild'] -ne '10.0.22000.1455'){throw 'CVE-2023-21768 fixed-build rule regression'}

  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  $mainScript=Get-Content "$PSScriptRoot\DriverRiskScout.ps1" -Raw
  if($mainScript -notmatch "ApplicabilityStatus.+ResearchLead"){throw 'Disabled applicability fallback fields missing from main orchestration'}

  Write-Host 'CVE Applicability Engine regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item "$PSScriptRoot\state-test" -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "CVE Applicability Engine regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.InvocationInfo){Write-Host ("  At: " + $_.InvocationInfo.PositionMessage) -ForegroundColor DarkYellow}
  if($_.ScriptStackTrace){Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow}
}

# DriverRiskScout 3.0 advanced intelligence/policy/lineage regression.
try{
  Import-Module "$PSScriptRoot\Modules\Intelligence.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\PolicySimulation.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\DriverLineage.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\SignerIntel.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Remediation.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\EvidenceGraph.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Timeline.psm1" -Force -DisableNameChecking

  $tmp=Join-Path $PSScriptRoot 'drs3-test'
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Path $tmp -Force|Out-Null

  $hashA=('a'*64)
  $hashB=('b'*64)

  $kevFixture=[ordered]@{
    catalogVersion='test'
    dateReleased='2026-08-10'
    vulnerabilities=@([ordered]@{
      cveID='CVE-2024-41498';vendorProject='Test';product='Driver';vulnerabilityName='Test known exploited driver';
      dateAdded='2026-01-01';dueDate='2026-01-21';knownRansomwareCampaignUse='Unknown';requiredAction='Apply vendor update'
    })
  }
  $kevPath=Join-Path $tmp 'kev.json'
  $kevFixture|ConvertTo-Json -Depth 10|Set-Content $kevPath -Encoding UTF8
  $kev=Import-DRSCisaKevIndex -Path $kevPath
  if($kev.Count -ne 1 -or -not $kev.ByCve.ContainsKey('CVE-2024-41498')){throw 'CISA KEV fixture import failed'}

  $lolFixture=@([ordered]@{
    Id='test-lol';Category='vulnerable driver';Verified='TRUE';Usecase='Elevate privileges';
    KnownVulnerableSamples=@([ordered]@{Filename='old.sys';SHA256=$hashA})
  })
  $lolPath=Join-Path $tmp 'lol.json'
  $lolFixture|ConvertTo-Json -Depth 10|Set-Content $lolPath -Encoding UTF8
  $lol=Import-DRSLolDriversIndex -Path $lolPath
  if($lol.Entries -ne 1 -or $lol.Samples -ne 1 -or -not $lol.BySha256.ContainsKey($hashA)){throw 'LOLDrivers fixture import failed'}

  $xmlPath=Join-Path $tmp 'block.xml'
  @"
<SiPolicy>
  <VersionEx>10.9.8.7</VersionEx>
  <PolicyID>{11111111-1111-1111-1111-111111111111}</PolicyID>
  <FileRules>
    <Deny ID="ID_DENY_TEST" FriendlyName="test" Hash="$hashA" />
    <FileAttrib ID="ID_FILEATTRIB_TEST" FileName="old.sys" MinimumFileVersion="1.0.0.0" />
  </FileRules>
</SiPolicy>
"@|Set-Content $xmlPath -Encoding UTF8
  $ms=Import-DRSMicrosoftBlocklistSnapshot -XmlPath $xmlPath
  if(-not $ms.Available -or $ms.ExactHashCount -ne 1 -or $ms.Version -ne '10.9.8.7'){throw 'Microsoft blocklist fixture parse failed'}

  $inv=@(
    [pscustomobject]@{FileName='old.sys';OriginalFilename='driver.sys';Path='C:\DriverStore\old.sys';SHA256=$hashA;FileVersion='1.0.0.0';Company='Test Vendor';Running=$false;Sources='DriverStore';LolDriversExact=$true;MicrosoftBlocklistExact=$false;Signer='CN=Test';CertificateThumbprint='ABC';CertificateIssuer='CN=CA';SignatureStatus='Valid'},
    [pscustomobject]@{FileName='new.sys';OriginalFilename='driver.sys';Path='C:\Windows\System32\drivers\new.sys';SHA256=$hashB;FileVersion='2.0.0.0';Company='Test Vendor';Running=$true;Sources='System32';LolDriversExact=$false;MicrosoftBlocklistExact=$false;Signer='CN=Test';CertificateThumbprint='ABC';CertificateIssuer='CN=CA';SignatureStatus='Valid'}
  )
  $snap=[pscustomobject]@{
    Microsoft=$ms
    Manifest=[ordered]@{sources=[ordered]@{Microsoft_Driver_Blocklist=[ordered]@{fetched_at=(Get-Date).ToString('o')}}}
  }
  $core=[pscustomobject]@{ThreatIntel=[pscustomobject]@{MicrosoftExactHashes=0;MicrosoftBlocklistSource='Local Windows example policy'}}
  $coverage=Get-DRSBlocklistCoverage -Inventory $inv -CoreReport $core -IntelSnapshot $snap
  if($coverage.InstalledLatestMatches -ne 1 -or $coverage.CoverageGapCandidates -ne 1){throw 'Microsoft coverage-gap regression failed'}

  $protection=[pscustomobject]@{VulnerableDriverBlocklistEnabled=$true;HVCIRegistryEnabled=$true}
  $appControl=[pscustomobject]@{EnforcedCount=1}
  $sim=@(New-DRSPolicySimulation -Inventory $inv -Protection $protection -AppControl $appControl -BlocklistCoverage $coverage)
  if(@($sim|Where-Object PolicyGap).Count -ne 1){throw 'Policy simulation gap regression failed'}

  $lineage=@(New-DRSDriverLineage -Inventory $inv -LatestBlockMatches $coverage.Matches)
  $lg=@($lineage|Where-Object Identity -eq 'driver.sys'|Select-Object -First 1)
  if($lg.Count -ne 1 -or $lg[0].UniqueVersions -ne 2 -or $lg[0].OlderVulnerableCopies -ne 1){throw 'Driver lineage regression failed'}

  $signers=@(New-DRSSignerIntelligence -Inventory $inv -LatestBlockMatches $coverage.Matches)
  if($signers.Count -lt 1 -or $signers[0].Drivers -ne 2 -or $signers[0].LocalSignerRiskScore -le 0){throw 'Signer intelligence regression failed'}

  $finding=[pscustomobject]@{
    FileName='old.sys';Path='C:\DriverStore\old.sys';SHA256=$hashA;CVEs='CVE-2024-41498';CVEList=@('CVE-2024-41498');
    Priority='High';Classification='Known';Running=$false;DriverServices='OldSvc';RecommendedAction='Update/remove';
    LOLDriversEntryId='test-lol';MicrosoftBlocklistExact=$false;Signer='CN=Test';LocalSignerRisk='Elevated'
  }
  $kevFinding=@(Add-DRSKevIntelligence -Objects @($finding) -KevIndex $kev)
  if(-not $kevFinding[0].CisaKevLive -or $kevFinding[0].CisaKevCves -notcontains 'CVE-2024-41498'){throw 'KEV enrichment regression failed'}

  $timeline=@([pscustomobject]@{Time='2026-08-10T10:00:00Z';Type='driver_loaded';EventId='6';Driver='C:\DriverStore\old.sys';SHA256=$hashA})
  $timelineFinding=@(Add-DRSTimelineContextToFindings -Findings @($kevFinding[0]) -Timeline $timeline)
  if($timelineFinding[0].TimelineLoadCount -ne 1){throw 'Timeline correlation regression failed'}

  $graphs=@(New-DRSEvidenceGraph -Findings @($timelineFinding[0]) -Timeline $timeline)
  if($graphs.Count -ne 1 -or @($graphs[0].Nodes).Count -lt 5){throw 'Evidence graph regression failed'}

  $rem=@(New-DRSRemediationPlan -Findings @($timelineFinding[0]) -Applicability @() -PolicySimulation $sim -Lineages $lineage)
  if($rem.Count -lt 3){throw "Expected finding, policy-gap and lineage remediation records; got $($rem.Count)"}

  $liveLol=@(Get-DRSLiveLolDriverMatches -Inventory $inv -LolIndex $lol)
  if($liveLol.Count -ne 1 -or $liveLol[0].SHA256 -ne $hashA){throw 'Live LOLDrivers correlation regression failed'}

  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'DriverRiskScout 3.0 advanced modules regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item (Join-Path $PSScriptRoot 'drs3-test') -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "DriverRiskScout 3.0 advanced modules regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.InvocationInfo){Write-Host ("  At: " + $_.InvocationInfo.PositionMessage) -ForegroundColor DarkYellow}
  if($_.ScriptStackTrace){Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow}
}

# DriverRiskScout 3.1 package intelligence regression; fixture-only/read-only.
try{
  Import-Module "$PSScriptRoot\Modules\PackageIntelligence.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\CodeIntegrityDecision.psm1" -Force -DisableNameChecking
  Import-Module "$PSScriptRoot\Modules\Remediation.psm1" -Force -DisableNameChecking

  $tmp=Join-Path $PSScriptRoot 'drs31-test'
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Path $tmp -Force|Out-Null

  [xml]$fixture=@"
<pnputil>
  <driver>
    <PublishedName>oem42.inf</PublishedName>
    <OriginalName>testdriver.inf</OriginalName>
    <ProviderName>Example Vendor</ProviderName>
    <ClassName>System</ClassName>
    <ClassGuid>{11111111-2222-3333-4444-555555555555}</ClassGuid>
    <DriverVersion>1.2.3.4</DriverVersion>
    <DriverDate>2026-01-01</DriverDate>
    <SignerName>Example Signer</SignerName>
    <devices><count>0</count></devices>
    <files>
      <file><Name>testdriver.inf</Name></file>
      <file><Name>testdriver.cat</Name></file>
      <file><Name>testdriver.sys</Name></file>
    </files>
  </driver>
</pnputil>
"@
  $parsed=@(Convert-DRSPnpUtilXmlToPackageRecords -Xml $fixture)
  if($parsed.Count -ne 1){throw "Expected one PnPUtil package, got $($parsed.Count)"}
  if($parsed[0].PublishedName -ne 'oem42.inf' -or $parsed[0].OriginalName -ne 'testdriver.inf'){throw 'PnPUtil XML field regression'}
  if(@($parsed[0].Files).Count -ne 3 -or $parsed[0].DevicesCount -ne 0){throw 'PnPUtil XML files/devices regression'}

  $inf=Join-Path $tmp 'testdriver.inf'
  @'
[Version]
Signature="$Windows NT$"
Class=System
ClassGuid={11111111-2222-3333-4444-555555555555}
Provider=%Provider%
CatalogFile=testdriver.cat
DriverVer=01/01/2026,1.2.3.4

[Manufacturer]
%Provider%=Models,NTamd64

[Models.NTamd64]
%Device%=Install,PCI\VEN_1234&DEV_5678
'@|Set-Content $inf -Encoding Unicode
  $meta=Get-DRSInfMetadata -InfPath $inf
  if(-not $meta.Exists -or $meta.CatalogFile -ne 'testdriver.cat'){throw 'INF CatalogFile regression'}
  if(@($meta.HardwareIds|Where-Object {$_ -like 'PCI\VEN_1234*'}).Count -ne 1){throw 'INF Hardware ID regression'}

  $hash1=('1'*64);$hash2=('2'*64)
  $pkg=[pscustomobject]@{
    PublishedName='oem42.inf';OriginalName='testdriver.inf';PackageIdentity='testdriver.inf|example vendor|system';
    ProviderName='Example Vendor';ClassName='System';DriverVersion='1.2.3.4';InfSHA256=('a'*64);
    CatalogSHA256=('b'*64);CatalogThumbprint='ABC';Files=@('testdriver.inf','testdriver.cat','testdriver.sys');
    FileHashes=@([pscustomobject]@{RelativePath='testdriver.sys';Path='C:\fake\testdriver.sys';SHA256=$hash1;Extension='.sys'});
    SysFiles=@('testdriver.sys');DevicesCount=0;StartedDevices=0;BootCritical=$false;TrustStatus='CatalogSignatureIssue';
    CatalogPath='C:\fake\testdriver.cat';HardwareExposureScore=0;HardwareExposureLevel='Inactive/Unbound';
    DeviceProblems=0;Unused=$true;PackageFingerprint='';FingerprintCompleteness='Full'
  }
  $fp1=Get-DRSPackageFingerprint $pkg
  $fp2=Get-DRSPackageFingerprint $pkg
  if($fp1 -ne $fp2 -or $fp1 -notmatch '^[0-9a-f]{64}$'){throw 'Package fingerprint determinism regression'}
  $pkg.FileHashes=@([pscustomobject]@{RelativePath='testdriver.sys';Path='C:\fake\testdriver.sys';SHA256=$hash2;Extension='.sys'})
  $fp3=Get-DRSPackageFingerprint $pkg
  if($fp3 -eq $fp1){throw 'Package fingerprint failed to change after file hash change'}
  $pkg.PackageFingerprint=$fp1

  $baseline=Join-Path $tmp 'golden.json'
  Save-DRSPackageBaseline -Packages @($pkg) -Path $baseline|Out-Null
  $changed=$pkg.PSObject.Copy()
  $changed.PackageFingerprint=$fp3
  $diff=@(Compare-DRSPackageBaseline -Packages @($changed) -BaselinePath $baseline)
  if($diff.Count -ne 1 -or $diff[0].Type -ne 'SameVersionDifferentFingerprint' -or $diff[0].Severity -ne 'High'){throw 'Golden baseline same-version drift regression'}

  $ci=@(New-DRSCodeIntegrityDecisions -Events @([pscustomobject]@{
    TimeCreated='2026-08-10T12:00:00Z';Id=3033;LevelDisplayName='Error';
    Message='The driver C:\Windows\System32\drivers\testdriver.sys could not be loaded because its signature could not be verified.'
  }))
  if($ci.Count -ne 1 -or $ci[0].Decision -ne 'BlockedOrSignatureFailure' -or $ci[0].Confidence -ne 'High'){throw 'Code Integrity decision regression'}

  $exposure=Get-DRSHardwareExposure -Package ([pscustomobject]@{
    DevicesCount=2;StartedDevices=1;BootCritical=$true;ClassName='System';SysFiles=@('testdriver.sys')
  }) -DriverInventory @([pscustomobject]@{FileName='testdriver.sys';Running=$true})
  if($exposure.Score -lt 80){throw "Expected high hardware exposure fixture, got $($exposure.Score)"}

  $graph=New-DRSPackageTrustGraph $pkg
  if(@($graph.Nodes).Count -lt 2 -or @($graph.Edges).Count -lt 1){throw 'Package trust graph regression'}

  $deviceProblem=[pscustomobject]@{DeviceName='Example Device';InfName='oem42.inf';DeviceID='PCI\TEST';Status='Error';ConfigManagerErrorCode=52;Started=$false}
  $actions=@(New-DRSPackageRemediationActions -Packages @($pkg) -DeviceProblems @($deviceProblem) -BaselineChanges @($diff))
  if(@($actions|Where-Object ItemType -eq 'Driver Package Trust').Count -ne 1){throw 'Package trust remediation regression'}
  if(@($actions|Where-Object ItemType -eq 'Unused Driver Package').Count -ne 1){throw 'Unused package remediation regression'}
  if(@($actions|Where-Object ItemType -eq 'PnP Device Problem').Count -ne 1){throw 'Device problem remediation regression'}
  if(@($actions|Where-Object ItemType -eq 'Golden Package Baseline').Count -ne 1){throw 'Golden baseline remediation regression'}

  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'DriverRiskScout 3.1 package intelligence regression: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Remove-Item (Join-Path $PSScriptRoot 'drs31-test') -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "DriverRiskScout 3.1 package intelligence regression FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if($_.InvocationInfo){Write-Host ("  At: " + $_.InvocationInfo.PositionMessage) -ForegroundColor DarkYellow}
  if($_.ScriptStackTrace){Write-Host ("  Stack: " + $_.ScriptStackTrace) -ForegroundColor DarkYellow}
}

# Investigation module smoke test; no network or driver interaction.
try{
  Import-Module "$PSScriptRoot\Modules\Investigation.psm1" -Force -DisableNameChecking
  $sample=[pscustomobject]@{
    FileName='sample.sys';Path='C:\Windows\System32\drivers\sample.sys';SHA256=('a'*64);
    Classification='Known';LOLDriversEntryId='00000000-0000-0000-0000-000000000000';
    MicrosoftBlocklistExact=$false;MicrosoftVersionHint=$false;ThreatProfileConfidence='';
    ThreatProfileProjects='';AdvisoryResources='';CVEs='CVE-2024-12345';DriverServices='SampleSvc';
    Running=$false;CurrentExploitabilityScore=30;Usecase='';PresentDevices='';BroadDeviceAcl=$false;
    CVEList=@('CVE-2024-12345');ExploitIntelCves=@('CVE-2024-12345');ExploitIntelMatches=@();
    ExploitIntelTypes=@();ExploitIntelReferences=@();ResearchMaturityScore=0;ExploitIntelMaxCVSS=0
  }
  $links=@(Get-DRSSourceLinks $sample)
  $cmds=@(Get-DRSSafeValidationCommands $sample)
  if(@($links|Where-Object Name -like 'GitHub*').Count -lt 1){throw 'GitHub source link missing'}
  if(@($cmds|Where-Object Command -match 'sc\.exe query').Count -ne 1){throw 'Safe sc.exe query command missing'}
  if(@($cmds|Where-Object Command -match 'sc\.exe (create|start)').Count -ne 0){throw 'Unsafe service command generated'}
  $cimCmd=@($cmds|Where-Object Title -eq 'Kernel-Service nach Dateiname suchen'|Select-Object -First 1).Command
  if([string]::IsNullOrWhiteSpace([string]$cimCmd)){throw 'CIM validation command missing'}
  if($cimCmd -notmatch 'Where-Object \{ .*PathName.* \}'){throw 'CIM validation command formatting failed'}
  Write-Host 'Investigation module smoke test: OK' -ForegroundColor Green
}catch{
  $failed=$true
  Write-Host "Investigation module smoke test FAILED: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "PowerShell: $($PSVersionTable.PSVersion)"
Write-Host 'This self-test does not run a driver scan or contact the Collector.'
if($failed){exit 1}else{exit 0}
