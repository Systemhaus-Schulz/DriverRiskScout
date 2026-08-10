Set-StrictMode -Version 2.0

function Get-DRSApplicabilityProperty {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    if($Object -is [System.Collections.IDictionary]){
        foreach($k in $Object.Keys){
            if([string]::Equals([string]$k,$Name,[System.StringComparison]::Ordinal)){return $Object[$k]}
        }
        $ci=@(
            foreach($k in $Object.Keys){
                if([string]::Equals([string]$k,$Name,[System.StringComparison]::OrdinalIgnoreCase)){$k}
            }
        )
        if($ci.Count -eq 1){return $Object[$ci[0]]}
        return $Default
    }
    $p=$Object.PSObject.Properties[$Name]
    if($null -eq $p){return $Default}
    return $p.Value
}

function Resolve-DRSApplicabilityDbPath {
    param([string]$Path,[string]$AgentRoot)
    if([string]::IsNullOrWhiteSpace($Path)){return (Join-Path $AgentRoot 'profiles\cve-applicability.json')}
    if([IO.Path]::IsPathRooted($Path)){return $Path}
    return (Join-Path $AgentRoot $Path)
}

function Import-DRSApplicabilityDatabase {
    param([Parameter(Mandatory)][string]$Path)
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){throw "CVE applicability database not found: $Path"}
    return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable -Depth 50)
}

function ConvertTo-DRSVersionObject {
    param([string]$Text)
    if([string]::IsNullOrWhiteSpace($Text)){return $null}
    $m=[regex]::Match($Text,'(?<!\d)(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?')
    if(-not $m.Success){return $null}
    $fourth=if($m.Groups[4].Success){$m.Groups[4].Value}else{'0'}
    try{return [version]::Parse(('{0}.{1}.{2}.{3}' -f $m.Groups[1].Value,$m.Groups[2].Value,$m.Groups[3].Value,$fourth))}catch{return $null}
}

function Get-DRSWindowsReleaseIdentity {
    param($HostReport,$Database)

    $caption=[string](Get-DRSApplicabilityProperty $HostReport 'OSCaption' (Get-DRSApplicabilityProperty $HostReport 'os_caption' ''))
    $osVersion=[string](Get-DRSApplicabilityProperty $HostReport 'OSVersion' (Get-DRSApplicabilityProperty $HostReport 'os_version' ''))
    $buildText=[string](Get-DRSApplicabilityProperty $HostReport 'BuildNumber' (Get-DRSApplicabilityProperty $HostReport 'build_number' ''))
    $build=0
    [void][int]::TryParse(($buildText -replace '[^\d].*$',''),[ref]$build)

    $ubr=0
    $displayVersion=''
    $productName=''
    try{
        $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if($null -ne $cv.UBR){$ubr=[int]$cv.UBR}
        $displayVersion=[string]$cv.DisplayVersion
        $productName=[string]$cv.ProductName
        if(-not $build -and $cv.CurrentBuildNumber){[void][int]::TryParse([string]$cv.CurrentBuildNumber,[ref]$build)}
    }catch{}

    $family=if($caption -match '(?i)Server'){'WindowsServer'}elseif($caption -match '(?i)Windows 11'){'Windows11'}elseif($caption -match '(?i)Windows 10'){'Windows10'}else{'Windows'}
    $release=$displayVersion
    $display=$(if($displayVersion){"$caption $displayVersion"}else{$caption})

    foreach($r in @((Get-DRSApplicabilityProperty $Database 'WindowsReleaseMap' @()))){
        $rf=[string](Get-DRSApplicabilityProperty $r 'Family' '')
        $rb=[int](Get-DRSApplicabilityProperty $r 'Build' 0)
        if($rb -eq $build -and ($rf -eq $family -or ($family -eq 'WindowsServer' -and $rf -eq 'WindowsServer'))){
            $release=[string](Get-DRSApplicabilityProperty $r 'Release' $release)
            $display=[string](Get-DRSApplicabilityProperty $r 'Display' $display)
            break
        }
    }

    $fullBuild=if($build -gt 0){"10.0.$build.$ubr"}else{$osVersion}
    [pscustomobject]@{
        Family=$family
        Release=$release
        Display=$display
        Caption=$caption
        ProductName=$productName
        OSVersion=$osVersion
        Build=$build
        UBR=$ubr
        FullBuild=$fullBuild
    }
}

function Get-DRSApplicabilityRule {
    param($Database,[string]$Cve,[string]$Driver)
    foreach($rule in @((Get-DRSApplicabilityProperty $Database 'Rules' @()))){
        if(-not [string]::Equals([string](Get-DRSApplicabilityProperty $rule 'CVE' ''),$Cve,[StringComparison]::OrdinalIgnoreCase)){continue}
        $names=@(Get-DRSApplicabilityProperty $rule 'DriverNames' @())
        if($names.Count -eq 0){return $rule}
        foreach($n in $names){
            if([string]::Equals([string]$n,$Driver,[StringComparison]::OrdinalIgnoreCase)){return $rule}
        }
    }
    return $null
}

function Test-DRSCveInFinding {
    param($Finding,[string]$Cve)
    if($null -eq $Finding){return $false}
    foreach($raw in @(
        (Get-DRSApplicabilityProperty $Finding 'CVEList' @()),
        (Get-DRSApplicabilityProperty $Finding 'ExploitIntelCves' @()),
        (Get-DRSApplicabilityProperty $Finding 'CVEs' '')
    )){
        foreach($v in @($raw)){
            foreach($piece in ([string]$v -split '[,;|\s]+')){
                if([string]::Equals($piece.Trim(),$Cve,[StringComparison]::OrdinalIgnoreCase)){return $true}
            }
        }
    }
    return $false
}

function Get-DRSExactKnownEvidence {
    param([array]$Findings,[string]$Path,[string]$Sha256,[string]$Cve)
    foreach($f in @($Findings)){
        $same=$false
        if($Path -and [string]::Equals([string](Get-DRSApplicabilityProperty $f 'Path' ''),$Path,[StringComparison]::OrdinalIgnoreCase)){$same=$true}
        elseif($Sha256 -and [string]::Equals([string](Get-DRSApplicabilityProperty $f 'SHA256' ''),$Sha256,[StringComparison]::OrdinalIgnoreCase)){$same=$true}
        if(-not $same){continue}
        if([string](Get-DRSApplicabilityProperty $f 'Classification' '') -eq 'Known' -and (Test-DRSCveInFinding $f $Cve)){
            return $f
        }
    }
    return $null
}

function Get-DRSNvdApplicabilitySummary {
    param([string]$Cve,[string]$CacheRoot,[bool]$EnableOnline=$false,[switch]$NoNetwork)
    if(-not $EnableOnline -or $NoNetwork -or [string]::IsNullOrWhiteSpace($Cve)){return $null}
    try{
        $nvd=Get-DRSNvdCve -Cve $Cve -CacheRoot $CacheRoot -NoNetwork:$NoNetwork
        if($null -eq $nvd){return $null}
        $wrapper=@($nvd.vulnerabilities|Select-Object -First 1)
        if($wrapper.Count -ne 1 -or $null -eq $wrapper[0].cve){return $null}
        $c=$wrapper[0].cve

        $description=''
        foreach($d in @($c.descriptions)){
            if([string]$d.lang -eq 'en'){$description=[string]$d.value;break}
        }

        $criteria=[System.Collections.Generic.List[string]]::new()
        function Add-Criteria($Nodes){
            foreach($node in @($Nodes)){
                foreach($cm in @($node.cpeMatch)){
                    if([bool]$cm.vulnerable -and $cm.criteria){$criteria.Add([string]$cm.criteria)|Out-Null}
                }
                if($node.nodes){Add-Criteria $node.nodes}
            }
        }
        if($c.configurations){Add-Criteria $c.configurations.nodes}

        [pscustomobject]@{
            CVE=[string]$c.id
            Status=[string]$c.vulnStatus
            Description=$description
            Published=[string]$c.published
            LastModified=[string]$c.lastModified
            CisaKev=($null -ne $c.cisaExploitAdd)
            CisaKevDate=[string]$c.cisaExploitAdd
            CisaVulnerabilityName=[string]$c.cisaVulnerabilityName
            CpeCriteria=$criteria.ToArray()
        }
    }catch{return $null}
}

function Get-DRSReleaseRuleMatch {
    param($Rule,$OsIdentity)
    foreach($rr in @((Get-DRSApplicabilityProperty $Rule 'AffectedReleases' @()))){
        $family=[string](Get-DRSApplicabilityProperty $rr 'Family' '')
        $release=[string](Get-DRSApplicabilityProperty $rr 'Release' '')
        $build=[int](Get-DRSApplicabilityProperty $rr 'Build' 0)
        $familyOk=([string]::Equals($family,[string]$OsIdentity.Family,[StringComparison]::OrdinalIgnoreCase))
        $releaseOk=([string]::Equals($release,[string]$OsIdentity.Release,[StringComparison]::OrdinalIgnoreCase))
        $buildOk=($build -eq 0 -or $build -eq [int]$OsIdentity.Build)
        if($familyOk -and ($releaseOk -or $buildOk)){return $rr}
    }
    return $null
}

function Get-DRSCveApplicabilityAssessment {
    param(
        $Lead,
        $HostReport,
        $Database,
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        [string]$CacheRoot='.',
        [bool]$EnableOnline=$false,
        [switch]$NoNetwork
    )
    $driver=[string](Get-DRSApplicabilityProperty $Lead 'FileName' '')
    $path=[string](Get-DRSApplicabilityProperty $Lead 'Path' '')
    $sha=[string](Get-DRSApplicabilityProperty $Lead 'SHA256' '')
    $cve=([string](Get-DRSApplicabilityProperty $Lead 'CVE' '')).ToUpperInvariant()
    $rule=Get-DRSApplicabilityRule -Database $Database -Cve $cve -Driver $driver
    $os=Get-DRSWindowsReleaseIdentity -HostReport $HostReport -Database $Database
    $nvd=Get-DRSNvdApplicabilitySummary -Cve $cve -CacheRoot $CacheRoot -EnableOnline:$EnableOnline -NoNetwork:$NoNetwork

    $status='ResearchLead'
    $confidence='Medium'
    $reason='Filename/CVE research mapping exists, but affected version/build applicability is not established.'
    $affectedRange=''
    $officialTitle=''
    $sources=@()
    $mappingStatus='Unknown'

    $known=Get-DRSExactKnownEvidence -Findings $Findings -Path $path -Sha256 $sha -Cve $cve
    if($known){
        $status='Confirmed'
        $confidence='Very High'
        $reason='An existing prioritized finding provides exact known-vulnerable evidence for this local file/CVE.'
        $mappingStatus='Current'
    } elseif($rule) {
        $mappingStatus=[string](Get-DRSApplicabilityProperty $rule 'MappingStatus' 'Current')
        $officialTitle=[string](Get-DRSApplicabilityProperty $rule 'OfficialTitle' '')
        $sources=@(Get-DRSApplicabilityProperty $rule 'Sources' @())

        if($mappingStatus -eq 'Stale'){
            $status='StaleMapping'
            $confidence='Very High'
            $reason=[string](Get-DRSApplicabilityProperty $rule 'Rationale' 'The supplied CVE-to-driver mapping is stale.')
        } else {
            $releaseRule=Get-DRSReleaseRuleMatch -Rule $rule -OsIdentity $os
            if($releaseRule){
                $fixed=[string](Get-DRSApplicabilityProperty $releaseRule 'FixedBuild' '')
                if($fixed){
                    $current=ConvertTo-DRSVersionObject ([string]$os.FullBuild)
                    $fixedVersion=ConvertTo-DRSVersionObject $fixed
                    $affectedRange=("Affected on {0} {1}; fixed at {2}" -f [string]$os.Family,[string]$os.Release,$fixed)
                    if($current -and $fixedVersion){
                        if($current -lt $fixedVersion){
                            $status='Affected'
                            $confidence='High'
                            $reason=("Current OS build {0} is below documented fixed build {1} for {2}." -f $os.FullBuild,$fixed,$cve)
                        } else {
                            $status='NotAffected'
                            $confidence='Very High'
                            $reason=("Current OS build {0} is at or above documented fixed build {1} for {2}." -f $os.FullBuild,$fixed,$cve)
                        }
                    } else {
                        $status='ResearchLead'
                        $confidence='Medium'
                        $reason='The Windows release is affected, but the local full build could not be compared reliably.'
                    }
                } else {
                    $status='ResearchLead'
                    $confidence='High'
                    $affectedRange=("Affected release family: {0} {1}" -f [string]$os.Family,[string]$os.Release)
                    $reason='The current Windows release is in the official affected-release list, but no reliable fixed-build boundary is bundled.'
                }
            } else {
                $closedAll=[bool](Get-DRSApplicabilityProperty $rule 'ClosedReleaseList' $false)
                $closedFamilies=@(Get-DRSApplicabilityProperty $rule 'ClosedReleaseFamilies' @())
                $closedForFamily=$closedAll
                if(-not $closedForFamily){
                    foreach($cf in $closedFamilies){
                        if([string]::Equals([string]$cf,[string]$os.Family,[StringComparison]::OrdinalIgnoreCase)){
                            $closedForFamily=$true
                            break
                        }
                    }
                }

                if($closedForFamily){
                    $status='NotAffected'
                    $confidence='High'
                    $affectedNames=@(
                        foreach($rr in @((Get-DRSApplicabilityProperty $rule 'AffectedReleases' @()))){
                            if([string]::Equals([string](Get-DRSApplicabilityProperty $rr 'Family' ''),[string]$os.Family,[StringComparison]::OrdinalIgnoreCase)){
                                "{0} {1}" -f [string](Get-DRSApplicabilityProperty $rr 'Family' ''),[string](Get-DRSApplicabilityProperty $rr 'Release' '')
                            }
                        }
                    )
                    $affectedRange=($affectedNames -join '; ')
                    $reason=("Current release {0} is not in the curated affected-release list for the {1} family for {2}." -f $os.Display,$os.Family,$cve)
                }
            }
        }
    }

    if($nvd){
        if(-not $officialTitle){$officialTitle=[string]$nvd.Description}
        if([string]$nvd.Status -match '(?i)Rejected'){
            $status='StaleMapping';$confidence='Very High';$reason='NVD currently marks this CVE as rejected.'
        }
    }

    [pscustomobject]@{
        FileName=$driver
        Path=$path
        SHA256=$sha
        FileVersion=[string](Get-DRSApplicabilityProperty $Lead 'FileVersion' '')
        CVE=$cve
        ResearchType=[string](Get-DRSApplicabilityProperty $Lead 'Type' '')
        CVSS=[double](Get-DRSApplicabilityProperty $Lead 'CVSS' 0)
        ApplicabilityStatus=$status
        ApplicabilityConfidence=$confidence
        ApplicabilityReason=$reason
        MappingStatus=$mappingStatus
        OfficialTitle=$officialTitle
        CurrentOS=$os.Display
        CurrentBuild=$os.FullBuild
        CurrentRelease=$os.Release
        AffectedRange=$affectedRange
        CisaKev=$(if($nvd){[bool]$nvd.CisaKev}else{$false})
        CisaKevDate=$(if($nvd){[string]$nvd.CisaKevDate}else{''})
        NvdStatus=$(if($nvd){[string]$nvd.Status}else{''})
        NvdDescription=$(if($nvd){[string]$nvd.Description}else{''})
        NvdLastModified=$(if($nvd){[string]$nvd.LastModified}else{''})
        Sources=$sources
    }
}

function Add-DRSCveApplicabilityToInventoryLeads {
    param(
        [AllowNull()][AllowEmptyCollection()][array]$Leads=@(),
        $HostReport,
        [Parameter(Mandatory)][string]$DatabasePath,
        [AllowNull()][AllowEmptyCollection()][array]$Findings=@(),
        [string]$CacheRoot='.',
        [bool]$EnableOnline=$false,
        [switch]$NoNetwork
    )
    $db=Import-DRSApplicabilityDatabase -Path $DatabasePath
    foreach($lead in @($Leads)){
        $a=Get-DRSCveApplicabilityAssessment -Lead $lead -HostReport $HostReport -Database $db -Findings $Findings -CacheRoot $CacheRoot -EnableOnline:$EnableOnline -NoNetwork:$NoNetwork
        foreach($p in $a.PSObject.Properties){
            if($p.Name -in @('FileName','Path','SHA256','FileVersion','CVE','ResearchType','CVSS')){continue}
            $lead|Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
        }
        $lead|Add-Member -NotePropertyName Applicability -NotePropertyValue ([string]$a.ApplicabilityReason) -Force
        $lead
    }
}

Export-ModuleMember -Function *
