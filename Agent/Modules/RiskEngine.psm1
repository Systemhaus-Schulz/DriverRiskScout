Set-StrictMode -Version 2.0

function Add-DRSExplainableRisk {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),$Protection,$AppControl,[AllowNull()][AllowEmptyCollection()][array]$CodeIntegrityEvents=@(),[hashtable]$ProvenanceByPath=@{})

    foreach($f in $Findings){
        $ti=0;$ex=0;$active=0;$why=New-Object System.Collections.Generic.List[string]
        if([string]$f.Classification -eq 'Known'){$ti+=70;$why.Add('+70 known vulnerable/blocked intelligence match')}
        if([string]$f.Verified -match 'TRUE|YES|1'){$ti+=15;$why.Add('+15 source marked verified')}
        if([bool]$f.MicrosoftBlocklistExact){$ti+=15;$why.Add('+15 exact Microsoft blocklist hash')}
        if([string]$f.ThreatProfileConfidence -match 'Exact'){$ti=[Math]::Min(100,$ti+20);$why.Add('+20 exact curated BYOVD profile')}

        if([string]$f.Path -match '\\System32\\drivers\\'){$ex+=20;$why.Add('+20 present in System32 drivers')}
        if([bool]$f.BroadDeviceAcl){$ex+=30;$why.Add('+30 broad device ACL')}
        if([string]$f.DeviceNames){$ex+=15;$why.Add('+15 device interface/string present')}
        if([string]$f.IoctlCandidates){$ex+=10;$why.Add('+10 private IOCTL candidates')}
        if([string]$f.DangerousImports){$ex+=15;$why.Add('+15 sensitive kernel imports')}
        if([string]$f.State -eq 'DriverStore only'){$ex+=5;$why.Add('+5 DriverStore presence only')}

        if([bool]$f.Running){$active+=55;$why.Add('+55 currently running')}
        if([bool]$f.RecentLoad){$active+=30;$why.Add('+30 recent driver-load telemetry')}
        if([bool]$f.RecentInstall){$active+=15;$why.Add('+15 recent driver installation telemetry')}

        if([bool]$Protection.HVCIRegistryEnabled){$active=[Math]::Max(0,$active-10);$why.Add('-10 HVCI enabled')}
        if([bool]$Protection.VulnerableDriverBlocklistEnabled){$active=[Math]::Max(0,$active-10);$why.Add('-10 vulnerable-driver blocklist enabled')}

        $policy=Get-DRSDriverPolicyAssessment -Finding $f -Protection $Protection -AppControl $AppControl -CodeIntegrityEvents $CodeIntegrityEvents
        $rem=[Math]::Round([Math]::Min(100,($ti*0.45)+($ex*0.30)+($active*0.25)))
        $priority=if($rem -ge 85){'Critical'}elseif($rem -ge 65){'High'}elseif($rem -ge 40){'Medium'}else{'Info'}

        [pscustomobject]@{
            FileName=[string]$f.FileName;Path=[string]$f.Path;SHA256=[string]$f.SHA256;Classification=[string]$f.Classification;
            ThreatIntelligenceScore=[Math]::Min(100,$ti);ExposureScore=[Math]::Min(100,$ex);ActiveRiskScore=[Math]::Min(100,$active);
            RemediationScore=$rem;Priority=$priority;WhyFlagged=($why -join '; ');
            PolicyAssessment=$policy.Status;PolicyConfidence=$policy.Confidence;PolicyReason=$policy.Reason;
            OriginalRemediationScore=[int]$f.RemediationScore;OriginalPriority=[string]$f.Priority;
            Running=[bool]$f.Running;RecentLoad=[bool]$f.RecentLoad;Company=[string]$f.Company;FileVersion=[string]$f.FileVersion;
            DriverServices=[string]$f.DriverServices;LOLDriversEntryId=[string]$f.LOLDriversEntryId;Category=[string]$f.Category;
            SignatureStatus=[string]$f.SignatureStatus;Signer=[string]$f.Signer;WHQLHint=[bool]$f.WHQLHint;DriverAgeYears=$f.DriverAgeYears;
            AdvisoryResources=[string]$f.AdvisoryResources;PatchAssessment=[string]$f.PatchAssessment;
            CVEs=[string]$f.CVEs;Verified=[string]$f.Verified;Usecase=[string]$f.Usecase;PrimitiveClass=[string]$f.PrimitiveClass;HeuristicCapabilities=[string]$f.HeuristicCapabilities;
            MicrosoftBlocklistExact=[bool]$f.MicrosoftBlocklistExact;MicrosoftVersionHint=[bool]$f.MicrosoftVersionHint;
            ThreatProfileConfidence=[string]$f.ThreatProfileConfidence;ThreatProfileProjects=[string]$f.ThreatProfileProjects;ThreatProfileIds=[string]$f.ThreatProfileIds;
            BroadDeviceAcl=[bool]$f.BroadDeviceAcl;DeviceNames=[string]$f.DeviceNames;PresentDevices=[string]$f.PresentDevices;
            IoctlCandidates=[string]$f.IoctlCandidates;DangerousImports=[string]$f.DangerousImports;State=[string]$f.State;RecentInstall=[bool]$f.RecentInstall;
            RecommendedAction=[string]$f.RecommendedAction
        }
    }
}

Export-ModuleMember -Function *
