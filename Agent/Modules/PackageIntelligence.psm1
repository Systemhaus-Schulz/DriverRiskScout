Set-StrictMode -Version 2.0

function Get-DRSPackageProp {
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
    try{
        $p=$Object.PSObject.Properties[$Name]
        if($null -ne $p){return $p.Value}
    }catch{}
    return $Default
}

function Get-DRSXmlChildText {
    param($Node,[string[]]$Names,[string]$Default='')
    if($null -eq $Node){return $Default}
    foreach($name in $Names){
        try{
            $direct=$Node.$name
            if($null -ne $direct -and -not [string]::IsNullOrWhiteSpace([string]$direct)){return ([string]$direct).Trim()}
        }catch{}
    }
    try{
        foreach($child in @($Node.ChildNodes)){
            foreach($name in $Names){
                if([string]::Equals([string]$child.LocalName,$name,[StringComparison]::OrdinalIgnoreCase)){
                    $v=[string]$child.InnerText
                    if(-not [string]::IsNullOrWhiteSpace($v)){return $v.Trim()}
                }
            }
        }
    }catch{}
    return $Default
}

function Get-DRSFileSha256Safe {
    param([string]$Path)
    if([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)){return ''}
    try{return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}catch{return ''}
}

function Get-DRSStringSha256 {
    param([string]$Text)
    $bytes=[Text.Encoding]::UTF8.GetBytes([string]$Text)
    $hash=[Security.Cryptography.SHA256]::HashData($bytes)
    return ([Convert]::ToHexString($hash)).ToLowerInvariant()
}

function Get-DRSDriverStoreInfIndex {
    param([string]$DriverStoreRoot)
    $index=@{}
    if(-not (Test-Path -LiteralPath $DriverStoreRoot -PathType Container)){return $index}
    foreach($dir in @(Get-ChildItem -LiteralPath $DriverStoreRoot -Directory -ErrorAction SilentlyContinue)){
        foreach($inf in @(Get-ChildItem -LiteralPath $dir.FullName -Filter '*.inf' -File -ErrorAction SilentlyContinue)){
            $key=$inf.Name.ToLowerInvariant()
            if(-not $index.ContainsKey($key)){$index[$key]=[System.Collections.Generic.List[string]]::new()}
            $index[$key].Add($inf.FullName)|Out-Null
        }
    }
    return $index
}

function Resolve-DRSPackageRoot {
    param([string]$PublishedName,[string]$OriginalName,[hashtable]$InfIndex)
    $windowsInf=if($env:SystemRoot){Join-Path $env:SystemRoot "INF\$PublishedName"}else{''}
    $publishedHash=Get-DRSFileSha256Safe $windowsInf
    $key=([IO.Path]::GetFileName([string]$OriginalName)).ToLowerInvariant()
    if($key -and $InfIndex.ContainsKey($key)){
        $candidates=@($InfIndex[$key])
        if($publishedHash){
            foreach($candidate in $candidates){
                if((Get-DRSFileSha256Safe $candidate) -eq $publishedHash){return (Split-Path $candidate -Parent)}
            }
        }
        if($candidates.Count -eq 1){return (Split-Path $candidates[0] -Parent)}
    }
    return ''
}

function Get-DRSInfMetadata {
    param([string]$InfPath)
    $result=[ordered]@{Path=$InfPath;Exists=$false;SHA256='';CatalogFile='';Provider='';Class='';ClassGuid='';DriverVer='';HardwareIds=@()}
    if(-not (Test-Path -LiteralPath $InfPath -PathType Leaf)){return [pscustomobject]$result}
    $result.Exists=$true
    $result.SHA256=Get-DRSFileSha256Safe $InfPath
    try{$text=Get-Content -LiteralPath $InfPath -Raw -ErrorAction Stop}catch{return [pscustomobject]$result}
    $catalog=[regex]::Match($text,'(?im)^\s*CatalogFile(?:\.[^=\r\n]+)?\s*=\s*([^;\r\n]+)')
    if($catalog.Success){$result.CatalogFile=$catalog.Groups[1].Value.Trim().Trim('"')}
    foreach($pair in @(
        @('Provider','(?im)^\s*Provider\s*=\s*([^;\r\n]+)'),
        @('Class','(?im)^\s*Class\s*=\s*([^;\r\n]+)'),
        @('ClassGuid','(?im)^\s*ClassGuid\s*=\s*([^;\r\n]+)'),
        @('DriverVer','(?im)^\s*DriverVer\s*=\s*([^;\r\n]+)')
    )){
        $m=[regex]::Match($text,$pair[1])
        if($m.Success){$result[$pair[0]]=$m.Groups[1].Value.Trim().Trim('"')}
    }
    $ids=[System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($m in [regex]::Matches($text,'(?im)\b(?:PCI|USB|HID|ACPI|ROOT|SWD|BTH|SCSI|IDE|STORAGE|DISPLAY)\\[A-Z0-9_&\\\-\{\}\.]+')){
        [void]$ids.Add($m.Value.Trim())
    }
    $result.HardwareIds=@($ids)
    return [pscustomobject]$result
}

function Find-DRSPackageFilePath {
    param([string]$PackageRoot,[string]$Name)
    if([string]::IsNullOrWhiteSpace($PackageRoot) -or [string]::IsNullOrWhiteSpace($Name)){return ''}
    if([IO.Path]::IsPathRooted($Name) -and (Test-Path -LiteralPath $Name -PathType Leaf)){return $Name}
    $direct=Join-Path $PackageRoot $Name
    if(Test-Path -LiteralPath $direct -PathType Leaf){return $direct}
    try{
        $leaf=[IO.Path]::GetFileName($Name)
        $hit=Get-ChildItem -LiteralPath $PackageRoot -File -Recurse -ErrorAction SilentlyContinue|Where-Object Name -ieq $leaf|Select-Object -First 1
        if($hit){return $hit.FullName}
    }catch{}
    return ''
}

function Get-DRSCatalogVerification {
    param(
        [string]$CatalogPath,
        [AllowNull()][AllowEmptyCollection()][array]$PackageFiles=@(),
        [bool]$EnableMembershipVerification=$true,
        [int]$MaxFiles=50
    )
    $r=[ordered]@{
        CatalogPath=$CatalogPath;Exists=$false;CatalogSHA256='';SignatureStatus='NotAvailable';Signer='';Thumbprint='';
        TimestampSigner='';MembershipVerification='NotAvailable';FilesChecked=0;FilesVerified=0;FilesFailed=0;SignToolAvailable=$false
    }
    if(-not (Test-Path -LiteralPath $CatalogPath -PathType Leaf)){return [pscustomobject]$r}
    $r.Exists=$true
    $r.CatalogSHA256=Get-DRSFileSha256Safe $CatalogPath
    try{
        $sig=Get-AuthenticodeSignature -FilePath $CatalogPath -ErrorAction Stop
        $r.SignatureStatus=[string]$sig.Status
        if($sig.SignerCertificate){
            $r.Signer=[string]$sig.SignerCertificate.Subject
            $r.Thumbprint=[string]$sig.SignerCertificate.Thumbprint
        }
        if($sig.TimeStamperCertificate){$r.TimestampSigner=[string]$sig.TimeStamperCertificate.Subject}
    }catch{$r.SignatureStatus='Error'}

    $signTool=Get-Command signtool.exe -ErrorAction SilentlyContinue
    if($signTool){$r.SignToolAvailable=$true}
    if(-not $EnableMembershipVerification -or -not $signTool){return [pscustomobject]$r}

    $validFiles=@($PackageFiles|Where-Object {$_ -and (Test-Path -LiteralPath $_ -PathType Leaf)}|Select-Object -First ([Math]::Max(1,$MaxFiles)))
    if($validFiles.Count -eq 0){return [pscustomobject]$r}
    $r.MembershipVerification='Verified'
    foreach($file in $validFiles){
        $r.FilesChecked++
        try{
            & $signTool.Source verify /pa /c $CatalogPath $file *> $null
            if($LASTEXITCODE -eq 0){$r.FilesVerified++}
            else{$r.FilesFailed++;$r.MembershipVerification='Failed'}
        }catch{$r.FilesFailed++;$r.MembershipVerification='Failed'}
    }
    return [pscustomobject]$r
}

function Convert-DRSPnpUtilXmlToPackageRecords {
    param([xml]$Xml)
    $rows=[System.Collections.Generic.List[object]]::new()
    $drivers=@()
    try{$drivers=@($Xml.pnputil.driver)}catch{}
    if($drivers.Count -eq 0){
        try{$drivers=@($Xml.SelectNodes('//*[local-name()="driver"]'))}catch{}
    }
    foreach($d in $drivers){
        $files=[System.Collections.Generic.List[string]]::new()
        try{
            foreach($f in @($d.files.file)){
                $name=Get-DRSXmlChildText $f @('Name','FileName')
                if(-not $name){$name=[string]$f}
                if($name){$files.Add($name.Trim())|Out-Null}
            }
        }catch{}
        $deviceIds=[System.Collections.Generic.List[string]]::new()
        try{
            foreach($dev in @($d.devices.device)){
                $id=Get-DRSXmlChildText $dev @('InstanceId','InstanceID','DeviceInstanceId','DeviceID','Id')
                if($id){$deviceIds.Add($id)|Out-Null}
            }
        }catch{}
        $deviceCount=0
        try{[void][int]::TryParse([string]$d.devices.count,[ref]$deviceCount)}catch{}
        if($deviceCount -eq 0 -and $deviceIds.Count -gt 0){$deviceCount=$deviceIds.Count}
        $rows.Add([pscustomobject]@{
            PublishedName=Get-DRSXmlChildText $d @('PublishedName','Published')
            OriginalName=Get-DRSXmlChildText $d @('OriginalName','OriginalFileName','OriginalInfName')
            ProviderName=Get-DRSXmlChildText $d @('ProviderName','Provider')
            ClassName=Get-DRSXmlChildText $d @('ClassName','Class')
            ClassGuid=Get-DRSXmlChildText $d @('ClassGuid','ClassGUID')
            DriverVersion=Get-DRSXmlChildText $d @('DriverVersion','Version')
            DriverDate=Get-DRSXmlChildText $d @('DriverDate','Date')
            SignerName=Get-DRSXmlChildText $d @('SignerName','Signer')
            DevicesCount=$deviceCount
            DeviceInstanceIds=$deviceIds.ToArray()
            Files=$files.ToArray()
        })|Out-Null
    }
    return $rows.ToArray()
}

function Invoke-DRSPnpUtilStructuredInventory {
    param([string]$OutputDirectory)
    $xmlPath=Join-Path $OutputDirectory '_pnputil-driver-packages.xml'
    Remove-Item $xmlPath -Force -ErrorAction SilentlyContinue
    $pnputil=Get-Command pnputil.exe -ErrorAction SilentlyContinue
    if(-not $pnputil){return [pscustomobject]@{Available=$false;Path='';Packages=@();Error='pnputil.exe not found'}}
    $err=''
    try{
        & $pnputil.Source /enum-drivers /devices /files /format xml /output-file $xmlPath *> $null
        if($LASTEXITCODE -ne 0 -or -not (Test-Path $xmlPath)){
            $raw=& $pnputil.Source /enum-drivers /devices /files /format xml 2>$null
            if($LASTEXITCODE -eq 0 -and $raw){$raw -join [Environment]::NewLine|Set-Content $xmlPath -Encoding UTF8}
        }
        if(-not (Test-Path $xmlPath)){throw 'PnPUtil did not produce structured XML output.'}
        [xml]$xml=Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop
        $packages=@(Convert-DRSPnpUtilXmlToPackageRecords -Xml $xml)
        return [pscustomobject]@{Available=$true;Path=$xmlPath;Packages=$packages;Error=''}
    }catch{
        $err=$_.Exception.Message
        return [pscustomobject]@{Available=$false;Path=$(if(Test-Path $xmlPath){$xmlPath}else{''});Packages=@();Error=$err}
    }
}

function Get-DRSPnpDeviceInventory {
    $signed=@()
    $entities=@()
    try{$signed=@(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop)}catch{}
    try{$entities=@(Get-CimInstance Win32_PnPEntity -ErrorAction Stop)}catch{}
    $entityById=@{}
    foreach($e in $entities){
        $id=[string]$e.PNPDeviceID
        if($id){$entityById[$id.ToLowerInvariant()]=$e}
    }
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($d in $signed){
        $id=[string]$d.DeviceID
        $entity=$(if($id -and $entityById.ContainsKey($id.ToLowerInvariant())){$entityById[$id.ToLowerInvariant()]}else{$null})
        $code=0
        try{$code=[int]$entity.ConfigManagerErrorCode}catch{}
        $status=[string]$d.Status
        $problem=($code -ne 0 -or ($status -and $status -notmatch '^(OK|Unknown)$'))
        $rows.Add([pscustomobject]@{
            InfName=[string]$d.InfName
            DeviceID=$id
            DeviceName=[string]$d.DeviceName
            FriendlyName=[string]$d.FriendlyName
            HardwareID=[string]$d.HardWareID
            DriverVersion=[string]$d.DriverVersion
            DriverName=[string]$d.DriverName
            DriverProviderName=[string]$d.DriverProviderName
            Manufacturer=[string]$d.Manufacturer
            Signer=[string]$d.Signer
            IsSigned=[bool]$d.IsSigned
            Started=[bool]$d.Started
            Status=$status
            ConfigManagerErrorCode=$code
            Problem=$problem
            Location=$(if($entity){[string]$entity.LocationInformation}else{''})
        })|Out-Null
    }
    return $rows.ToArray()
}

function Get-DRSDismDriverMap {
    $map=@{}
    try{
        foreach($d in @(Get-WindowsDriver -Online -All -ErrorAction Stop)){
            $published=[string](Get-DRSPackageProp $d 'Driver' '')
            if(-not $published){$published=[string](Get-DRSPackageProp $d 'PublishedName' '')}
            if(-not $published){continue}
            $map[$published.ToLowerInvariant()]=[pscustomobject]@{
                BootCritical=[bool](Get-DRSPackageProp $d 'BootCritical' $false)
                Inbox=[bool](Get-DRSPackageProp $d 'Inbox' $false)
                OriginalFileName=[string](Get-DRSPackageProp $d 'OriginalFileName' '')
                ProviderName=[string](Get-DRSPackageProp $d 'ProviderName' '')
                ClassName=[string](Get-DRSPackageProp $d 'ClassName' '')
                Version=[string](Get-DRSPackageProp $d 'Version' '')
                Date=[string](Get-DRSPackageProp $d 'Date' '')
            }
        }
    }catch{}
    return $map
}

function Get-DRSPackageFingerprint {
    param($Package)
    $files=@(
        foreach($f in @($Package.FileHashes)){
            [ordered]@{Path=[string]$f.RelativePath;SHA256=[string]$f.SHA256}
        }
    )|Sort-Object Path
    $data=[ordered]@{
        OriginalName=[string]$Package.OriginalName
        ProviderName=[string]$Package.ProviderName
        ClassName=[string]$Package.ClassName
        DriverVersion=[string]$Package.DriverVersion
        InfSHA256=[string]$Package.InfSHA256
        CatalogSHA256=[string]$Package.CatalogSHA256
        CatalogThumbprint=[string]$Package.CatalogThumbprint
        Files=$files
    }
    return (Get-DRSStringSha256 -Text ($data|ConvertTo-Json -Depth 10 -Compress))
}

function Get-DRSHardwareExposure {
    param($Package,[AllowNull()][AllowEmptyCollection()][array]$DriverInventory=@())
    $score=0
    $devices=[int]$Package.DevicesCount
    $started=[int]$Package.StartedDevices
    if($devices -gt 0){$score+=30}
    if($started -gt 0){$score+=15}
    if([bool]$Package.BootCritical){$score+=25}
    $running=0
    $sys=@($Package.SysFiles)
    foreach($i in @($DriverInventory)){
        if([string](Get-DRSPackageProp $i 'Running' 'False') -notmatch 'True|1'){continue}
        $fn=[string](Get-DRSPackageProp $i 'FileName' '')
        if(@($sys|Where-Object {[IO.Path]::GetFileName([string]$_) -ieq $fn}).Count -gt 0){$running++}
    }
    if($running -gt 0){$score+=20}
    if([string]$Package.ClassName -match '(?i)system|storage|scsi|hdc|net|display'){ $score+=5 }
    if($devices -ge 5){$score+=5}
    $score=[Math]::Min(100,$score)
    $level=$(if($score -ge 80){'Critical operational exposure'}elseif($score -ge 60){'High'}elseif($score -ge 35){'Medium'}elseif($score -gt 0){'Low'}else{'Inactive/Unbound'})
    return [pscustomobject]@{Score=$score;Level=$level;RunningDrivers=$running}
}

function New-DRSPackageTrustGraph {
    param($Package)
    $nodes=[System.Collections.Generic.List[object]]::new()
    $edges=[System.Collections.Generic.List[object]]::new()
    $root="package:$([string]$Package.PublishedName)"
    $nodes.Add([pscustomobject]@{Id=$root;Type='Package';Label=[string]$Package.PublishedName;Evidence=[string]$Package.PackageFingerprint})|Out-Null
    if($Package.InfPath){
        $id="inf:$([string]$Package.InfSHA256)";$nodes.Add([pscustomobject]@{Id=$id;Type='INF';Label=[string]$Package.OriginalName;Evidence=[string]$Package.InfSHA256})|Out-Null
        $edges.Add([pscustomobject]@{From=$root;To=$id;Relation='described by'})|Out-Null
    }
    if($Package.CatalogPath){
        $id="cat:$([string]$Package.CatalogSHA256)";$nodes.Add([pscustomobject]@{Id=$id;Type='Catalog';Label=[IO.Path]::GetFileName([string]$Package.CatalogPath);Evidence="$([string]$Package.CatalogSignatureStatus) / $([string]$Package.CatalogThumbprint)"})|Out-Null
        $edges.Add([pscustomobject]@{From=$root;To=$id;Relation='trusted by catalog'})|Out-Null
    }
    foreach($f in @($Package.FileHashes|Select-Object -First 100)){
        $id="file:$([string]$f.SHA256)";$nodes.Add([pscustomobject]@{Id=$id;Type='File';Label=[string]$f.RelativePath;Evidence=[string]$f.SHA256})|Out-Null
        $edges.Add([pscustomobject]@{From=$root;To=$id;Relation='contains'})|Out-Null
    }
    foreach($d in @($Package.Devices|Select-Object -First 50)){
        $id="device:$([string]$d.DeviceID)";$nodes.Add([pscustomobject]@{Id=$id;Type='Device';Label=[string]$d.DeviceName;Evidence="$([string]$d.DeviceID) / Problem=$([bool]$d.Problem)"})|Out-Null
        $edges.Add([pscustomobject]@{From=$root;To=$id;Relation='bound to'})|Out-Null
    }
    return [pscustomobject]@{Package=[string]$Package.PublishedName;Fingerprint=[string]$Package.PackageFingerprint;Nodes=$nodes.ToArray();Edges=$edges.ToArray()}
}

function New-DRSDriverPackageInventory {
    param(
        [string]$OutputDirectory,
        [AllowNull()][AllowEmptyCollection()][array]$DriverInventory=@(),
        [bool]$EnableCatalogMembershipVerification=$true,
        [int]$MaxCatalogFilesToVerify=50,
        [int]$MaxPackageFilesToHash=500,
        [bool]$EnableDismMetadata=$true
    )
    $pn=Invoke-DRSPnpUtilStructuredInventory -OutputDirectory $OutputDirectory
    $devices=@(Get-DRSPnpDeviceInventory)
    $deviceByInf=@{}
    foreach($d in $devices){
        $key=([string]$d.InfName).ToLowerInvariant()
        if(-not $key){continue}
        if(-not $deviceByInf.ContainsKey($key)){$deviceByInf[$key]=[System.Collections.Generic.List[object]]::new()}
        $deviceByInf[$key].Add($d)|Out-Null
    }
    $dism=$(if($EnableDismMetadata){Get-DRSDismDriverMap}else{@{}})
    $store=if($env:SystemRoot){Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'}else{''}
    $infIndex=Get-DRSDriverStoreInfIndex -DriverStoreRoot $store

    $rawPackages=@($pn.Packages)
    $packageScope='Third-party DriverStore packages via PnPUtil'
    if($rawPackages.Count -eq 0 -and $deviceByInf.Count -gt 0){
        $packageScope='Bound PnP package fallback via CIM/DISM; unused-package assessment unavailable'
        $fallback=[System.Collections.Generic.List[object]]::new()
        foreach($infKey in $deviceByInf.Keys){
            $devs=@($deviceByInf[$infKey])
            $sample=$devs|Select-Object -First 1
            $fallback.Add([pscustomobject]@{
                PublishedName=[string]$sample.InfName;OriginalName='';ProviderName=[string]$sample.DriverProviderName;
                ClassName='';ClassGuid='';DriverVersion=[string]$sample.DriverVersion;DriverDate='';SignerName=[string]$sample.Signer;
                DevicesCount=$devs.Count;DeviceInstanceIds=@($devs|ForEach-Object{$_.DeviceID});
                Files=@($devs|ForEach-Object{$_.DriverName}|Where-Object{$_}|Sort-Object -Unique)
            })|Out-Null
        }
        $rawPackages=$fallback.ToArray()
    }

    $packages=[System.Collections.Generic.List[object]]::new()
    foreach($raw in @($rawPackages)){
        $published=[string]$raw.PublishedName
        $original=[string]$raw.OriginalName
        $key=$published.ToLowerInvariant()
        $dismRow=$(if($key -and $dism.ContainsKey($key)){$dism[$key]}else{$null})
        $effectiveOriginal=$(if($original){$original}elseif($dismRow){[string]$dismRow.OriginalFileName}else{''})
        $bound=$(if($key -and $deviceByInf.ContainsKey($key)){$deviceByInf[$key].ToArray()}else{@()})
        $root=Resolve-DRSPackageRoot -PublishedName $published -OriginalName $effectiveOriginal -InfIndex $infIndex
        $infPath=''
        if($root -and $effectiveOriginal){$infPath=Find-DRSPackageFilePath -PackageRoot $root -Name $effectiveOriginal}
        if(-not $infPath -and $published -and $env:SystemRoot){
            $candidate=Join-Path $env:SystemRoot "INF\$published"
            if(Test-Path $candidate){$infPath=$candidate}
        }
        $inf=Get-DRSInfMetadata -InfPath $infPath

        $resolved=[System.Collections.Generic.List[string]]::new()
        foreach($name in @($raw.Files)){
            $fp=Find-DRSPackageFilePath -PackageRoot $root -Name ([string]$name)
            if($fp){$resolved.Add($fp)|Out-Null}
        }
        if($infPath -and -not $resolved.Contains($infPath)){$resolved.Add($infPath)|Out-Null}

        $catalogName=[string]$inf.CatalogFile
        if(-not $catalogName){
            $catalogName=@($raw.Files|Where-Object {$_ -match '\.cat$'}|Select-Object -First 1)
            if($catalogName -is [array]){$catalogName=[string]($catalogName|Select-Object -First 1)}
        }
        $catalogPath=$(if($catalogName){Find-DRSPackageFilePath -PackageRoot $root -Name $catalogName}else{''})
        if($catalogPath -and -not $resolved.Contains($catalogPath)){$resolved.Add($catalogPath)|Out-Null}

        $fileHashes=[System.Collections.Generic.List[object]]::new()
        foreach($fp in @($resolved|Select-Object -Unique|Select-Object -First ([Math]::Max(1,$MaxPackageFilesToHash)))){
            $rel=$(if($root -and $fp.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){$fp.Substring($root.Length).TrimStart('\')}else{[IO.Path]::GetFileName($fp)})
            $fileHashes.Add([pscustomobject]@{RelativePath=$rel;Path=$fp;SHA256=(Get-DRSFileSha256Safe $fp);Extension=[IO.Path]::GetExtension($fp).ToLowerInvariant()})|Out-Null
        }

        $cat=Get-DRSCatalogVerification -CatalogPath $catalogPath -PackageFiles @($resolved) -EnableMembershipVerification:$EnableCatalogMembershipVerification -MaxFiles $MaxCatalogFilesToVerify
        $sys=@(
            @(
                @($raw.Files|Where-Object {$_ -match '\.sys$'}) +
                @($bound|ForEach-Object{[string]$_.DriverName}|Where-Object{$_ -match '\.sys$'})
            )|ForEach-Object{[IO.Path]::GetFileName([string]$_)}|Sort-Object -Unique
        )
        $problems=@($bound|Where-Object Problem)
        $started=@($bound|Where-Object Started).Count
        $trust=$(if(-not $catalogName){'CatalogUnresolved'}elseif(-not $cat.Exists -and -not $root){'CatalogUnresolved'}elseif(-not $cat.Exists){'CatalogMissing'}elseif($cat.SignatureStatus -ne 'Valid'){'CatalogSignatureIssue'}elseif($cat.MembershipVerification -eq 'Failed'){'CatalogMembershipFailure'}elseif($cat.MembershipVerification -eq 'Verified'){'Verified'}else{'CatalogSignatureValidMembershipNotVerified'})
        $provider=$(if($raw.ProviderName){[string]$raw.ProviderName}elseif($dismRow){[string]$dismRow.ProviderName}else{[string]$inf.Provider})
        $class=$(if($raw.ClassName){[string]$raw.ClassName}elseif($dismRow){[string]$dismRow.ClassName}else{[string]$inf.Class})
        $version=$(if($raw.DriverVersion){[string]$raw.DriverVersion}elseif($dismRow){[string]$dismRow.Version}else{[string]$inf.DriverVer})
        if(-not $effectiveOriginal){$effectiveOriginal=[IO.Path]::GetFileName($infPath)}
        $effectiveDeviceCount=$(if($bound.Count -gt 0){$bound.Count}else{[int]$raw.DevicesCount})
        $unusedKnown=[bool]$pn.Available
        $unused=($unusedKnown -and $effectiveDeviceCount -eq 0)

        $pkg=[pscustomobject]@{
            PublishedName=$published
            OriginalName=$effectiveOriginal
            PackageIdentity=(("$effectiveOriginal|$provider|$class").ToLowerInvariant())
            ProviderName=$provider
            ClassName=$class
            ClassGuid=$(if($raw.ClassGuid){[string]$raw.ClassGuid}else{[string]$inf.ClassGuid})
            DriverVersion=$version
            DriverDate=$(if($raw.DriverDate){[string]$raw.DriverDate}elseif($dismRow){[string]$dismRow.Date}else{''})
            SignerName=[string]$raw.SignerName
            DriverStorePath=$root
            InfPath=$infPath
            InfSHA256=[string]$inf.SHA256
            CatalogFile=$catalogName
            CatalogPath=$catalogPath
            CatalogSHA256=[string]$cat.CatalogSHA256
            CatalogSignatureStatus=[string]$cat.SignatureStatus
            CatalogSigner=[string]$cat.Signer
            CatalogThumbprint=[string]$cat.Thumbprint
            CatalogTimestampSigner=[string]$cat.TimestampSigner
            CatalogMembershipVerification=[string]$cat.MembershipVerification
            CatalogFilesChecked=[int]$cat.FilesChecked
            CatalogFilesVerified=[int]$cat.FilesVerified
            CatalogFilesFailed=[int]$cat.FilesFailed
            SignToolAvailable=[bool]$cat.SignToolAvailable
            TrustStatus=$trust
            DevicesCount=$effectiveDeviceCount
            StartedDevices=$started
            Unused=$unused
            UnusedAssessment=$(if(-not $unusedKnown){'Unknown - structured PnPUtil inventory unavailable'}elseif($unused){'PnPUtil devices.count=0'}else{'Bound/associated device(s) observed'})
            PackageScope=$packageScope
            DeviceProblems=$problems.Count
            Devices=@($bound)
            ProblemDevices=@($problems)
            HardwareIds=@($bound|ForEach-Object{$_.HardwareID}|Where-Object{$_}|Sort-Object -Unique)
            InfHardwareIds=@($inf.HardwareIds)
            Files=@($raw.Files)
            ResolvedFiles=@($resolved)
            SysFiles=$sys
            FileHashes=$fileHashes.ToArray()
            BootCritical=$(if($dismRow){[bool]$dismRow.BootCritical}else{$false})
            Inbox=$(if($dismRow){[bool]$dismRow.Inbox}else{$false})
            PnPUtilAvailable=[bool]$pn.Available
            PnPUtilError=[string]$pn.Error
        }
        $pkg|Add-Member -NotePropertyName PackageFingerprint -NotePropertyValue (Get-DRSPackageFingerprint $pkg) -Force
        $hashedSys=@($fileHashes|Where-Object {$_.Extension -eq '.sys' -and $_.SHA256}).Count
        $completeness=$(if($pkg.InfSHA256 -and $pkg.CatalogSHA256 -and $hashedSys -gt 0){'Full'}elseif($pkg.InfSHA256 -or $pkg.CatalogSHA256 -or $fileHashes.Count -gt 0){'Partial'}else{'MetadataOnly'})
        $pkg|Add-Member -NotePropertyName FingerprintCompleteness -NotePropertyValue $completeness -Force
        $pkg|Add-Member -NotePropertyName FingerprintFileCount -NotePropertyValue ([int]$fileHashes.Count) -Force
        $exposure=Get-DRSHardwareExposure -Package $pkg -DriverInventory $DriverInventory
        $pkg|Add-Member -NotePropertyName HardwareExposureScore -NotePropertyValue ([int]$exposure.Score) -Force
        $pkg|Add-Member -NotePropertyName HardwareExposureLevel -NotePropertyValue ([string]$exposure.Level) -Force
        $pkg|Add-Member -NotePropertyName RunningDriverFiles -NotePropertyValue ([int]$exposure.RunningDrivers) -Force
        $packages.Add($pkg)|Out-Null
    }

    $trustGraphs=@($packages|ForEach-Object{New-DRSPackageTrustGraph $_})
    $deviceProblems=@($devices|Where-Object Problem)
    return [pscustomobject]@{
        Available=[bool]$pn.Available
        PnPUtilXml=[string]$pn.Path
        Error=[string]$pn.Error
        Scope=$packageScope
        Packages=$packages.ToArray()
        Devices=$devices
        DeviceProblems=$deviceProblems
        TrustGraphs=$trustGraphs
    }
}

function Add-DRSPackageContextToInventory {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),[AllowNull()][AllowEmptyCollection()][array]$Packages=@())
    $byName=@{}
    $byHash=@{}
    foreach($p in @($Packages)){
        foreach($sys in @($p.SysFiles)){
            $leaf=[IO.Path]::GetFileName([string]$sys).ToLowerInvariant()
            if(-not $byName.ContainsKey($leaf)){$byName[$leaf]=[System.Collections.Generic.List[object]]::new()}
            $byName[$leaf].Add($p)|Out-Null
        }
        foreach($fh in @($p.FileHashes)){
            if($fh.Extension -eq '.sys' -and $fh.SHA256){$byHash[[string]$fh.SHA256]=$p}
        }
    }
    foreach($i in @($Inventory)){
        $p=$null
        $sha=[string](Get-DRSPackageProp $i 'SHA256' '')
        $fn=([string](Get-DRSPackageProp $i 'FileName' '')).ToLowerInvariant()
        if($sha -and $byHash.ContainsKey($sha)){$p=$byHash[$sha]}
        elseif($fn -and $byName.ContainsKey($fn)){$p=(@($byName[$fn]|Select-Object -First 1))[0]}
        if($p){
            foreach($pair in @(
                @('PackagePublishedName',$p.PublishedName),@('PackageOriginalName',$p.OriginalName),
                @('PackageFingerprint',$p.PackageFingerprint),@('PackageTrustStatus',$p.TrustStatus),
                @('PackageDevicesCount',$p.DevicesCount),@('PackageUnused',$p.Unused),
                @('HardwareExposureScore',$p.HardwareExposureScore),@('HardwareExposureLevel',$p.HardwareExposureLevel)
            )){$i|Add-Member -NotePropertyName $pair[0] -NotePropertyValue $pair[1] -Force}
        } else {
            foreach($pair in @(
                @('PackagePublishedName',''),@('PackageOriginalName',''),@('PackageFingerprint',''),
                @('PackageTrustStatus','Unmapped'),@('PackageDevicesCount',0),@('PackageUnused',$false),
                @('HardwareExposureScore',0),@('HardwareExposureLevel','Unknown')
            )){$i|Add-Member -NotePropertyName $pair[0] -NotePropertyValue $pair[1] -Force}
        }
        $i
    }
}

function Add-DRSPackageContextToFindings {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),[AllowNull()][AllowEmptyCollection()][array]$Packages=@())
    $inventoryLike=@($Findings)
    return @(Add-DRSPackageContextToInventory -Inventory $inventoryLike -Packages $Packages)
}

function New-DRSPackageBaseline {
    param([AllowNull()][AllowEmptyCollection()][array]$Packages=@())
    return [ordered]@{
        schema_version='1.0'
        created_at=(Get-Date).ToString('o')
        computer_name=$env:COMPUTERNAME
        packages=@(
            $Packages|ForEach-Object{
                [ordered]@{
                    PackageIdentity=[string]$_.PackageIdentity
                    PublishedName=[string]$_.PublishedName
                    OriginalName=[string]$_.OriginalName
                    ProviderName=[string]$_.ProviderName
                    DriverVersion=[string]$_.DriverVersion
                    PackageFingerprint=[string]$_.PackageFingerprint
                    TrustStatus=[string]$_.TrustStatus
                    FingerprintCompleteness=[string]$_.FingerprintCompleteness
                }
            }|Sort-Object PackageIdentity,PublishedName
        )
    }
}

function Save-DRSPackageBaseline {
    param([AllowNull()][AllowEmptyCollection()][array]$Packages=@(),[Parameter(Mandatory)][string]$Path)
    $parent=Split-Path $Path -Parent
    if($parent -and -not (Test-Path $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
    New-DRSPackageBaseline -Packages $Packages|ConvertTo-Json -Depth 20|Set-Content $Path -Encoding UTF8
    return $Path
}

function Compare-DRSPackageBaseline {
    param([AllowNull()][AllowEmptyCollection()][array]$Packages=@(),[string]$BaselinePath)
    if([string]::IsNullOrWhiteSpace($BaselinePath) -or -not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)){return @()}
    try{$baseline=Get-Content -LiteralPath $BaselinePath -Raw|ConvertFrom-Json -AsHashtable -Depth 30}catch{return @()}
    $old=@{}
    foreach($p in @((Get-DRSPackageProp $baseline 'packages' @()))){
        $id=[string](Get-DRSPackageProp $p 'PackageIdentity' '')
        if($id){$old[$id]=$p}
    }
    $current=@{}
    foreach($p in @($Packages)){if($p.PackageIdentity){$current[[string]$p.PackageIdentity]=$p}}
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($id in $current.Keys){
        $p=$current[$id]
        if(-not $old.ContainsKey($id)){
            $rows.Add([pscustomobject]@{Type='UnexpectedPackage';PackageIdentity=$id;PublishedName=$p.PublishedName;OldFingerprint='';NewFingerprint=$p.PackageFingerprint;OldVersion='';NewVersion=$p.DriverVersion;Severity='High';Reason='Package identity is not present in the golden baseline.'})|Out-Null
        } else {
            $o=$old[$id]
            $oldFp=[string](Get-DRSPackageProp $o 'PackageFingerprint' '')
            if($oldFp -and $oldFp -ne [string]$p.PackageFingerprint){
                $sameVersion=([string](Get-DRSPackageProp $o 'DriverVersion' '') -eq [string]$p.DriverVersion)
                $oldCompleteness=[string](Get-DRSPackageProp $o 'FingerprintCompleteness' '')
                $newCompleteness=[string](Get-DRSPackageProp $p 'FingerprintCompleteness' '')
                $strongFingerprint=($sameVersion -and $oldCompleteness -and $oldCompleteness -eq $newCompleteness -and $newCompleteness -ne 'MetadataOnly')
                $type=$(if($strongFingerprint){'SameVersionDifferentFingerprint'}elseif($sameVersion){'FingerprintEvidenceChanged'}else{'PackageChanged'})
                $severity=$(if($strongFingerprint){'High'}else{'Medium'})
                $reason=$(if($strongFingerprint){'Same package version has a different fingerprint with comparable fingerprint completeness.'}elseif($sameVersion){'Same package version has different fingerprint evidence, but collection completeness differs or is metadata-only.'}else{'Package fingerprint/version changed from the golden baseline.'})
                $rows.Add([pscustomobject]@{Type=$type;PackageIdentity=$id;PublishedName=$p.PublishedName;OldFingerprint=$oldFp;NewFingerprint=$p.PackageFingerprint;OldVersion=[string](Get-DRSPackageProp $o 'DriverVersion' '');NewVersion=$p.DriverVersion;OldCompleteness=$oldCompleteness;NewCompleteness=$newCompleteness;Severity=$severity;Reason=$reason})|Out-Null
            }
        }
    }
    foreach($id in $old.Keys){
        if(-not $current.ContainsKey($id)){
            $o=$old[$id]
            $rows.Add([pscustomobject]@{Type='MissingExpectedPackage';PackageIdentity=$id;PublishedName=[string](Get-DRSPackageProp $o 'PublishedName' '');OldFingerprint=[string](Get-DRSPackageProp $o 'PackageFingerprint' '');NewFingerprint='';OldVersion=[string](Get-DRSPackageProp $o 'DriverVersion' '');NewVersion='';Severity='Medium';Reason='Package from the golden baseline is missing.'})|Out-Null
        }
    }
    return $rows.ToArray()
}

Export-ModuleMember -Function *
