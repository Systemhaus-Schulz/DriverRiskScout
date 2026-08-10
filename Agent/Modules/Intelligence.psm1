Set-StrictMode -Version 2.0

function Get-DRSIntelProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    if($Object -is [System.Collections.IDictionary]){
        foreach($key in $Object.Keys){
            if([string]::Equals([string]$key,$Name,[System.StringComparison]::Ordinal)){return $Object[$key]}
        }
        $ci=@(
            foreach($key in $Object.Keys){
                if([string]::Equals([string]$key,$Name,[System.StringComparison]::OrdinalIgnoreCase)){$key}
            }
        )
        if($ci.Count -eq 1){return $Object[$ci[0]]}
        return $Default
    }
    try{
        $p=$Object.PSObject.Properties[$Name]
        if($null -ne $p){return $p.Value}
    }catch{}
    return $Default
}

function Get-DRSIntelFileSha256 {
    param([string]$Path)
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return ''}
    try{return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}catch{return ''}
}

function Get-DRSIntelManifest {
    param([string]$Root)
    $path=Join-Path $Root 'manifest.json'
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){return [ordered]@{version=1;sources=[ordered]@{}}}
    try{return (Get-Content -LiteralPath $path -Raw|ConvertFrom-Json -AsHashtable -Depth 30)}catch{return [ordered]@{version=1;sources=[ordered]@{}}}
}

function Save-DRSIntelManifest {
    param([string]$Root,$Manifest)
    if(-not (Test-Path -LiteralPath $Root)){New-Item -ItemType Directory -Path $Root -Force|Out-Null}
    $Manifest|ConvertTo-Json -Depth 30|Set-Content (Join-Path $Root 'manifest.json') -Encoding UTF8
}

function Test-DRSIntelSourceFresh {
    param($Source,[int]$TtlHours)
    if($null -eq $Source){return $false}
    $fetched=[string](Get-DRSIntelProp $Source 'fetched_at' '')
    if([string]::IsNullOrWhiteSpace($fetched)){return $false}
    try{return ([datetimeoffset]::Parse($fetched) -gt [datetimeoffset]::Now.AddHours(-[Math]::Max(1,$TtlHours)))}catch{return $false}
}

function Invoke-DRSIntelDownload {
    param([string]$Url,[string]$Destination,[int]$TimeoutSeconds=30)
    $parent=Split-Path $Destination -Parent
    if($parent -and -not (Test-Path $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
    $tmp="$Destination.tmp"
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    try{
        $old=$ProgressPreference
        $ProgressPreference='SilentlyContinue'
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -TimeoutSec $TimeoutSeconds -Headers @{'User-Agent'='DriverRiskScout/3.0.0'} -ErrorAction Stop
        Move-Item $tmp $Destination -Force
    }finally{
        $ProgressPreference=$old
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    return (Resolve-Path $Destination).Path
}

function Get-DRSMicrosoftBlocklistXml {
    param([string]$ExtractRoot)
    if(-not (Test-Path -LiteralPath $ExtractRoot -PathType Container)){return ''}
    $xmls=@(Get-ChildItem -LiteralPath $ExtractRoot -Filter '*.xml' -Recurse -File -ErrorAction SilentlyContinue)
    if($xmls.Count -eq 0){return ''}
    $preferred=@($xmls|Where-Object {$_.Name -match '(?i)RecommendedDriverBlock.*Enforced|SiPolicy.*Enforced'}|Sort-Object Length -Descending|Select-Object -First 1)
    if($preferred.Count){return $preferred[0].FullName}
    return ($xmls|Sort-Object Length -Descending|Select-Object -First 1).FullName
}

function Import-DRSMicrosoftBlocklistSnapshot {
    param([string]$XmlPath)
    $hashes=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $names=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $ruleCount=0;$version='';$policyId='';$friendlyName=''
    if(-not (Test-Path -LiteralPath $XmlPath -PathType Leaf)){
        return [pscustomobject]@{Available=$false;XmlPath='';SHA256=@();FileNames=@();ExactHashCount=0;FileNameCount=0;RuleCount=0;Version='';PolicyId='';FriendlyName=''}
    }
    try{
        $text=Get-Content -LiteralPath $XmlPath -Raw
        foreach($m in [regex]::Matches($text,'(?i)\bHash\s*=\s*"([0-9a-f]{64})"')){[void]$hashes.Add($m.Groups[1].Value.ToLowerInvariant())}
        [xml]$xml=$text
        foreach($n in @($xml.SelectNodes('//*'))){
            if($null -eq $n){continue}
            if($n.LocalName -match '^(Deny|FileAttrib)$'){$ruleCount++}
            foreach($attrName in @('FileName','OriginalFileName','InternalName','ProductName')){
                try{
                    $v=[string]$n.Attributes[$attrName].Value
                    if($v -and $v -match '\.sys$'){[void]$names.Add($v)}
                }catch{}
            }
        }
        try{$version=[string]$xml.SelectSingleNode('//*[local-name()="VersionEx"]').InnerText}catch{}
        try{$policyId=[string]$xml.SelectSingleNode('//*[local-name()="PolicyID"]').InnerText}catch{}
        try{
            $setting=$xml.SelectSingleNode('//*[local-name()="Setting"][@ValueName="Name"]//*[local-name()="String"]')
            if($setting){$friendlyName=[string]$setting.InnerText}
        }catch{}
    }catch{}
    return [pscustomobject]@{
        Available=$true;XmlPath=$XmlPath;SHA256=@($hashes);FileNames=@($names);
        ExactHashCount=$hashes.Count;FileNameCount=$names.Count;RuleCount=$ruleCount;
        Version=$version;PolicyId=$policyId;FriendlyName=$friendlyName
    }
}

function Import-DRSCisaKevIndex {
    param([string]$Path)
    $index=@{};$count=0;$catalogVersion='';$dateReleased=''
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return [pscustomobject]@{ByCve=$index;Count=0;CatalogVersion='';DateReleased=''}}
    try{
        $o=Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable -Depth 30
        $catalogVersion=[string](Get-DRSIntelProp $o 'catalogVersion' '')
        $dateReleased=[string](Get-DRSIntelProp $o 'dateReleased' '')
        foreach($v in @((Get-DRSIntelProp $o 'vulnerabilities' @()))){
            $cve=([string](Get-DRSIntelProp $v 'cveID' '')).ToUpperInvariant()
            if($cve -match '^CVE-\d{4}-\d{4,}$'){
                $index[$cve]=$v;$count++
            }
        }
    }catch{}
    return [pscustomobject]@{ByCve=$index;Count=$count;CatalogVersion=$catalogVersion;DateReleased=$dateReleased}
}

function Import-DRSLolDriversIndex {
    param([string]$Path)
    $sha=@{};$count=0;$samples=0
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return [pscustomobject]@{BySha256=$sha;Entries=0;Samples=0}}
    try{
        $db=@(Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -AsHashtable -Depth 50)
        foreach($entry in $db){
            $count++
            foreach($sample in @((Get-DRSIntelProp $entry 'KnownVulnerableSamples' @()))){
                $h=([string](Get-DRSIntelProp $sample 'SHA256' '')).ToLowerInvariant()
                if($h -match '^[0-9a-f]{64}$'){
                    if(-not $sha.ContainsKey($h)){$sha[$h]=[System.Collections.Generic.List[object]]::new()}
                    $sha[$h].Add([pscustomobject]@{Entry=$entry;Sample=$sample})|Out-Null
                    $samples++
                }
            }
        }
    }catch{}
    return [pscustomobject]@{BySha256=$sha;Entries=$count;Samples=$samples}
}

function Get-DRSLocalMicrosoftBlocklistXml {
    $candidates=@(
        "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\RecommendedDriverBlock_Enforced.xml",
        "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\RecommendedDriverBlock_Audit.xml"
    )
    foreach($c in $candidates){if(Test-Path -LiteralPath $c -PathType Leaf){return $c}}
    return ''
}

function Update-DRSIntelligence {
    param($Config,[string]$CacheRoot,[switch]$NoNetwork,[switch]$Force,[string]$LogPath='')
    $root=Join-Path $CacheRoot 'intelligence'
    if(-not (Test-Path $root)){New-Item -ItemType Directory -Path $root -Force|Out-Null}
    $manifest=Get-DRSIntelManifest -Root $root
    if(-not (Get-DRSIntelProp $manifest 'sources' $null)){$manifest['sources']=[ordered]@{}}
    $sources=$manifest['sources']
    $ttl=[int](Get-DRSIntelProp $Config.Intelligence 'TtlHours' 24)
    $timeout=[int](Get-DRSIntelProp $Config.Intelligence 'TimeoutSeconds' 30)
    $now=[datetimeoffset]::Now.ToString('o')

    $lolPath=Join-Path $root 'loldrivers.json'
    $kevPath=Join-Path $root 'cisa-kev.json'
    $msZip=Join-Path $root 'microsoft-vulnerable-driver-blocklist.zip'
    $msExtract=Join-Path $root 'microsoft-vulnerable-driver-blocklist'
    $msXml=Get-DRSMicrosoftBlocklistXml -ExtractRoot $msExtract

    $defs=@(
        [pscustomobject]@{Name='LOLDrivers';Url=[string]$Config.Intelligence.LolDriversUrl;Path=$lolPath;Kind='json'},
        [pscustomobject]@{Name='CISA_KEV';Url=[string]$Config.Intelligence.CisaKevUrl;Path=$kevPath;Kind='json'},
        [pscustomobject]@{Name='Microsoft_Driver_Blocklist';Url=[string]$Config.Intelligence.MicrosoftBlocklistUrl;Path=$msZip;Kind='zip'}
    )

    foreach($d in $defs){
        $existing=$(if($sources.Contains($d.Name)){$sources[$d.Name]}else{$null})
        $need=$Force -or -not (Test-Path -LiteralPath $d.Path -PathType Leaf) -or -not (Test-DRSIntelSourceFresh -Source $existing -TtlHours $ttl)
        $err=''
        if($need -and -not $NoNetwork -and [bool]$Config.Intelligence.UpdateOnScan){
            try{
                Invoke-DRSIntelDownload -Url $d.Url -Destination $d.Path -TimeoutSeconds $timeout|Out-Null
                if($d.Kind -eq 'json'){
                    Get-Content -LiteralPath $d.Path -Raw|ConvertFrom-Json -AsHashtable -Depth 50|Out-Null
                } elseif($d.Kind -eq 'zip'){
                    Remove-Item $msExtract -Recurse -Force -ErrorAction SilentlyContinue
                    Expand-Archive -LiteralPath $d.Path -DestinationPath $msExtract -Force
                    $msXml=Get-DRSMicrosoftBlocklistXml -ExtractRoot $msExtract
                    if(-not $msXml){throw 'No XML policy found in Microsoft blocklist package.'}
                }
                $sources[$d.Name]=[ordered]@{
                    url=$d.Url;path=$d.Path;fetched_at=$now;sha256=(Get-DRSIntelFileSha256 $d.Path);
                    status='Current';error=''
                }
            }catch{
                $err=$_.Exception.Message
                $sources[$d.Name]=[ordered]@{
                    url=$d.Url;path=$d.Path;fetched_at=[string](Get-DRSIntelProp $existing 'fetched_at' '');
                    sha256=(Get-DRSIntelFileSha256 $d.Path);status=$(if(Test-Path $d.Path){'CachedWithUpdateError'}else{'Unavailable'});error=$err
                }
            }
        } elseif($NoNetwork -and $need){
            $sources[$d.Name]=[ordered]@{
                url=$d.Url;path=$d.Path;fetched_at=[string](Get-DRSIntelProp $existing 'fetched_at' '');
                sha256=(Get-DRSIntelFileSha256 $d.Path);status=$(if(Test-Path $d.Path){'CachedOffline'}else{'UnavailableOffline'});error=''
            }
        } elseif($existing){
            $sources[$d.Name]=$existing
        } else {
            $sources[$d.Name]=[ordered]@{url=$d.Url;path=$d.Path;fetched_at='';sha256=(Get-DRSIntelFileSha256 $d.Path);status=$(if(Test-Path $d.Path){'Cached'}else{'Unavailable'});error=''}
        }
    }

    $sources['NVD_API']=[ordered]@{
        url='https://services.nvd.nist.gov/rest/json/cves/2.0';path='';fetched_at='';sha256='';
        status='OnDemand';error='CVE-specific enrichment uses the NVD CVE 2.0 API with cveIds.'
    }
    $manifest['updated_at']=$now
    $manifest['sources']=$sources
    Save-DRSIntelManifest -Root $root -Manifest $manifest

    $lol=Import-DRSLolDriversIndex -Path $lolPath
    $kev=Import-DRSCisaKevIndex -Path $kevPath
    $msXml=Get-DRSMicrosoftBlocklistXml -ExtractRoot $msExtract
    $ms=Import-DRSMicrosoftBlocklistSnapshot -XmlPath $msXml

    return [pscustomobject]@{
        Root=$root;Manifest=$manifest;LolDriversPath=$(if(Test-Path $lolPath){$lolPath}else{''});
        CisaKevPath=$(if(Test-Path $kevPath){$kevPath}else{''});MicrosoftBlocklistZip=$(if(Test-Path $msZip){$msZip}else{''});
        MicrosoftBlocklistXml=$msXml;LocalMicrosoftBlocklistXml=(Get-DRSLocalMicrosoftBlocklistXml);LolDrivers=$lol;Kev=$kev;Microsoft=$ms
    }
}

function Get-DRSCvesFromObject {
    param($Object)
    $set=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach($name in @('CVE','CVEs','CVEList','ExploitIntelCves')){
        $raw=Get-DRSIntelProp $Object $name $null
        foreach($v in @($raw)){
            foreach($m in [regex]::Matches([string]$v,'CVE-\d{4}-\d{4,}','IgnoreCase')){[void]$set.Add($m.Value.ToUpperInvariant())}
        }
    }
    return @($set)
}

function Add-DRSKevIntelligence {
    param([AllowNull()][AllowEmptyCollection()][array]$Objects=@(),$KevIndex)
    foreach($o in @($Objects)){
        $hits=[System.Collections.Generic.List[object]]::new()
        foreach($cve in @(Get-DRSCvesFromObject $o)){
            if($KevIndex.ByCve.ContainsKey($cve)){
                $v=$KevIndex.ByCve[$cve]
                $hits.Add([pscustomobject]@{
                    CVE=$cve
                    Vendor=[string](Get-DRSIntelProp $v 'vendorProject' '')
                    Product=[string](Get-DRSIntelProp $v 'product' '')
                    VulnerabilityName=[string](Get-DRSIntelProp $v 'vulnerabilityName' '')
                    DateAdded=[string](Get-DRSIntelProp $v 'dateAdded' '')
                    DueDate=[string](Get-DRSIntelProp $v 'dueDate' '')
                    KnownRansomwareCampaignUse=[string](Get-DRSIntelProp $v 'knownRansomwareCampaignUse' '')
                    RequiredAction=[string](Get-DRSIntelProp $v 'requiredAction' '')
                })|Out-Null
            }
        }
        $o|Add-Member -NotePropertyName CisaKevLive -NotePropertyValue ($hits.Count -gt 0) -Force
        $o|Add-Member -NotePropertyName CisaKevCves -NotePropertyValue @($hits|ForEach-Object{$_.CVE}) -Force
        $o|Add-Member -NotePropertyName CisaKevDetails -NotePropertyValue $hits.ToArray() -Force
        if($o.PSObject.Properties['CisaKev']){$o.CisaKev=([bool]$o.CisaKev -or $hits.Count -gt 0)}
        $o
    }
}

function Get-DRSLiveLolDriverMatches {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),$LolIndex)
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($item in @($Inventory)){
        $sha=([string](Get-DRSIntelProp $item 'SHA256' '')).ToLowerInvariant()
        if($sha -and $LolIndex.BySha256.ContainsKey($sha)){
            foreach($match in @($LolIndex.BySha256[$sha])){
                $entry=$match.Entry;$sample=$match.Sample
                $rows.Add([pscustomobject]@{
                    FileName=[string](Get-DRSIntelProp $item 'FileName' '')
                    Path=[string](Get-DRSIntelProp $item 'Path' '')
                    SHA256=$sha
                    FileVersion=[string](Get-DRSIntelProp $item 'FileVersion' '')
                    Running=[bool]([string](Get-DRSIntelProp $item 'Running' 'False') -match 'True|1')
                    EntryId=[string](Get-DRSIntelProp $entry 'Id' '')
                    Category=[string](Get-DRSIntelProp $entry 'Category' '')
                    Verified=[string](Get-DRSIntelProp $entry 'Verified' '')
                    Usecase=[string](Get-DRSIntelProp $entry 'Usecase' '')
                    Source='LOLDrivers live intelligence snapshot'
                })|Out-Null
            }
        }
    }
    return $rows.ToArray()
}

function Get-DRSBlocklistCoverage {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),$CoreReport,$IntelSnapshot)
    $latest=$IntelSnapshot.Microsoft
    $set=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach($h in @($latest.SHA256)){if($h){[void]$set.Add([string]$h)}}
    $blockMatches=[System.Collections.Generic.List[object]]::new()
    $gaps=[System.Collections.Generic.List[object]]::new()
    foreach($i in @($Inventory)){
        $sha=([string](Get-DRSIntelProp $i 'SHA256' '')).ToLowerInvariant()
        if(-not $sha -or -not $set.Contains($sha)){continue}
        $localExact=[bool]([string](Get-DRSIntelProp $i 'MicrosoftBlocklistExact' 'False') -match 'True|1')
        $row=[pscustomobject]@{
            FileName=[string](Get-DRSIntelProp $i 'FileName' '')
            Path=[string](Get-DRSIntelProp $i 'Path' '')
            SHA256=$sha
            FileVersion=[string](Get-DRSIntelProp $i 'FileVersion' '')
            Running=[bool]([string](Get-DRSIntelProp $i 'Running' 'False') -match 'True|1')
            LatestRecommendedBlock=$true
            CoreBlocklistExact=$localExact
            CoverageGapCandidate=(-not $localExact)
            Reason=$(if($localExact){'Exact SHA256 appears in both the current scan blocklist source and the latest cached Microsoft recommended blocklist.'}else{'Exact SHA256 appears in the latest cached Microsoft recommended blocklist but was not an exact match in the core blocklist source used by this scan.'})
        }
        $blockMatches.Add($row)|Out-Null
        if(-not $localExact){$gaps.Add($row)|Out-Null}
    }
    $coreHashes=0;$coreSource=''
    try{$coreHashes=[int]$CoreReport.ThreatIntel.MicrosoftExactHashes}catch{}
    try{$coreSource=[string]$CoreReport.ThreatIntel.MicrosoftBlocklistSource}catch{}
    $src=$null
    try{$src=$IntelSnapshot.Manifest.sources['Microsoft_Driver_Blocklist']}catch{}
    $fetched=[string](Get-DRSIntelProp $src 'fetched_at' '')
    $age=$null
    try{$age=[Math]::Round(([datetimeoffset]::Now-[datetimeoffset]::Parse($fetched)).TotalDays,1)}catch{}
    $localReferenceAvailable=[bool]([string](Get-DRSIntelProp $IntelSnapshot 'LocalMicrosoftBlocklistXml' ''))
    $comparisonMode=$(if($localReferenceAvailable){'Local Windows example policy vs latest Microsoft recommended package'}else{'Latest package/core fallback; local-vs-latest gap assessment is limited'})
    return [pscustomobject]@{
        GapAssessmentAvailable=$localReferenceAvailable
        ComparisonMode=$comparisonMode
        LatestAvailable=[bool]$latest.Available
        LatestPolicyVersion=[string]$latest.Version
        LatestPolicyId=[string]$latest.PolicyId
        LatestFriendlyName=[string]$latest.FriendlyName
        LatestExactHashes=[int]$latest.ExactHashCount
        LatestFileNames=[int]$latest.FileNameCount
        CoreSource=$coreSource
        CoreExactHashes=$coreHashes
        FetchedAt=$fetched
        CacheAgeDays=$age
        InstalledLatestMatches=$blockMatches.Count
        CoverageGapCandidates=$gaps.Count
        Matches=$blockMatches.ToArray()
        Gaps=$gaps.ToArray()
    }
}

Export-ModuleMember -Function *
