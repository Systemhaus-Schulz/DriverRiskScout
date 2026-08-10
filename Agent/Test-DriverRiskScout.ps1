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
