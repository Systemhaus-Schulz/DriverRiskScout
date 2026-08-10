Set-StrictMode -Version 2.0

function Get-DRSProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){ return $Default }
    if($Object -is [System.Collections.IDictionary]){
        foreach($k in $Object.Keys){ if(([string]$k) -ceq $Name){ return $Object[$k] } }
        foreach($k in $Object.Keys){ if(([string]$k) -ieq $Name){ return $Object[$k] } }
        return $Default
    }
    try {
        $p = $Object.PSObject.Properties[$Name]
        if($null -ne $p){ return $p.Value }
    } catch {}
    return $Default
}

function Get-DRSCount {
    param([AllowNull()]$Value)
    if($null -eq $Value){ return 0 }
    return @($Value).Count
}

function ConvertTo-DRSHashtable {
    param($Object)
    if($null -eq $Object){ return $null }
    if($Object -is [System.Collections.IDictionary]){
        $h = [ordered]@{}
        foreach($k in $Object.Keys){ $h[[string]$k] = ConvertTo-DRSHashtable $Object[$k] }
        return $h
    }
    if($Object -is [pscustomobject]){
        $h = [ordered]@{}
        foreach($p in $Object.PSObject.Properties){ $h[$p.Name] = ConvertTo-DRSHashtable $p.Value }
        return $h
    }
    if(($Object -is [System.Collections.IEnumerable]) -and -not ($Object -is [string])){
        return @($Object | ForEach-Object { ConvertTo-DRSHashtable $_ })
    }
    return $Object
}

function Merge-DRSHashtable {
    param([System.Collections.IDictionary]$Base,[System.Collections.IDictionary]$Override)
    $result = [ordered]@{}
    foreach($k in $Base.Keys){ $result[$k] = $Base[$k] }
    foreach($k in $Override.Keys){
        if($result.Contains($k) -and $result[$k] -is [System.Collections.IDictionary] -and $Override[$k] -is [System.Collections.IDictionary]){
            $result[$k] = Merge-DRSHashtable (ConvertTo-DRSHashtable $result[$k]) (ConvertTo-DRSHashtable $Override[$k])
        } else {
            $result[$k] = $Override[$k]
        }
    }
    return $result
}

function Get-DRSDefaultConfig {
    return [ordered]@{
        Version = 3.1
        Mode = 'Local'
        Identity = [ordered]@{ Site = ''; Tags = @() }
        Scan = [ordered]@{
            IncludeStopped = $true
            DriverStore = $true
            EventLogs = $true
            LookbackDays = 30
            EnableNvdLookup = $false
            EnableYara = $false
            YaraExecutable = ''
            EnableDeviceAclProbe = $false
            MaxDeviceAclProbes = 25
            EnableOnlineCertificateRevocation = $false
            EnableExploitIntel = $true
            EnableExploitIntelOnline = $false
            ExploitDbPath = 'profiles\exploit-db.json'
            EnableCveApplicability = $true
            EnableCveApplicabilityOnline = $false
            CveApplicabilityDbPath = 'profiles\cve-applicability.json'
            GenerateSigmaRules = $true
        }
        Intelligence = [ordered]@{
            Enabled = $true
            UpdateOnScan = $true
            TtlHours = 24
            TimeoutSeconds = 30
            LolDriversUrl = 'https://www.loldrivers.io/api/drivers.json'
            CisaKevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
            MicrosoftBlocklistUrl = 'https://aka.ms/VulnerableDriverBlockList'
            EnableKev = $true
            EnableMicrosoftCoverage = $true
            EnablePolicySimulation = $true
            EnableDriverLineage = $true
            EnableSignerIntelligence = $true
            EnableRemediationPlanner = $true
            EnableEvidenceGraph = $true
        }
        PackageIntelligence = [ordered]@{
            Enabled = $true
            EnableCatalogMembershipVerification = $true
            MaxCatalogFilesToVerify = 50
            MaxPackageFilesToHash = 500
            EnableDismMetadata = $true
            GoldenBaselinePath = ''
        }
        Output = [ordered]@{
            Root = 'C:\ProgramData\DriverRiskScout\Reports'
            KeepReportsDays = 30
            IncludeFullInventoryInAgentPayload = $true
            Html = $true
            Json = $true
            Csv = $true
        }
        State = [ordered]@{
            Root = 'C:\ProgramData\DriverRiskScout\State'
            CacheRoot = 'C:\ProgramData\DriverRiskScout\Cache'
            SpoolRoot = 'C:\ProgramData\DriverRiskScout\Spool'
            SuppressInitialChangeEvents = $true
        }
        Collector = [ordered]@{
            Enabled = $false
            Url = 'https://drs-server.example.local:8443'
            ApiKeyEnvironmentVariable = 'DRS_COLLECTOR_API_KEY'
            SkipCertificateCheck = $false
            TimeoutSeconds = 30
            RetrySpoolBeforeScan = $true
        }
        Investigation = [ordered]@{
            GenerateDetailPages = $true
            IncludeGitHubSearchLinks = $true
            IncludeSafeValidationCommands = $true
        }
        Wazuh = [ordered]@{
            Enabled = $true
            OutputPath = 'C:\ProgramData\DriverRiskScout\wazuh-driver-findings.ndjson'
        }
        Performance = [ordered]@{
            MaxParallelism = 4
            IncrementalState = $true
        }
        ExitCodes = [ordered]@{
            Medium = 10
            High = 20
            Critical = 30
            Partial = 50
            Error = 90
        }
    }
}

function Get-DRSConfig {
    param([string]$Path)
    $base = Get-DRSDefaultConfig
    if([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)){
        return $base
    }
    $raw = Get-Content -LiteralPath $Path -Raw
    $custom = $raw | ConvertFrom-Json -AsHashtable -Depth 50
    return Merge-DRSHashtable $base $custom
}

function Initialize-DRSDirectory {
    param([Parameter(Mandatory)][string]$Path)
    if(-not (Test-Path -LiteralPath $Path)){
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function Write-DRSLog {
    param(
        [Parameter(Mandatory)][string]$LogPath,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')][string]$Level='INFO',
        [Parameter(Mandatory)][string]$Message,
        [hashtable]$Data
    )
    $record = [ordered]@{
        timestamp = (Get-Date).ToString('o')
        level = $Level
        message = $Message
    }
    if($Data){ $record.data = $Data }
    $line = $record | ConvertTo-Json -Compress -Depth 8
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    $fg = switch($Level){ 'ERROR'{'Red'} 'WARN'{'Yellow'} 'DEBUG'{'DarkGray'} default{'Gray'} }
    Write-Host ("[{0}] {1}" -f $Level,$Message) -ForegroundColor $fg
}

function Get-DRSAgentIdentity {
    param([string]$StateRoot,$Config)
    $path=Join-Path $StateRoot 'agent-id.txt'
    $id=''
    if(Test-Path $path -PathType Leaf){
        try{$id=(Get-Content $path -Raw).Trim()}catch{}
    }
    if($id -notmatch '^[0-9a-fA-F-]{36}$'){
        $id=[guid]::NewGuid().ToString()
        Set-Content $path $id -Encoding ASCII
    }
    $domain=''
    try{$domain=[string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain}catch{}
    return [pscustomobject]@{
        AgentId=$id
        ComputerName=$env:COMPUTERNAME
        Domain=$domain
        Site=[string]$Config.Identity.Site
        Tags=@($Config.Identity.Tags|ForEach-Object{[string]$_})
    }
}

function Remove-DRSOldReports {
    param([string]$Root,[int]$KeepDays)
    if(-not (Test-Path $Root)){ return }
    $cutoff=(Get-Date).AddDays(-[Math]::Max(1,$KeepDays))
    Get-ChildItem $Root -Directory -ErrorAction SilentlyContinue |
        Where-Object LastWriteTime -lt $cutoff |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

Export-ModuleMember -Function *
