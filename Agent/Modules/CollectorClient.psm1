Set-StrictMode -Version 2.0

function Get-DRSCollectorApiKey {
    param($Config)
    $envName=[string]$Config.Collector.ApiKeyEnvironmentVariable
    if([string]::IsNullOrWhiteSpace($envName)){return ''}
    $v=[string][Environment]::GetEnvironmentVariable($envName,'Process')
    if(-not [string]::IsNullOrWhiteSpace($v)){return $v}
    $v=[string][Environment]::GetEnvironmentVariable($envName,'Machine')
    if(-not [string]::IsNullOrWhiteSpace($v)){return $v}
    return [string][Environment]::GetEnvironmentVariable($envName,'User')
}

function Send-DRSCollectorPayload {
    param($Config,$Payload,[string]$SpoolRoot,[string]$LogPath)

    if(-not [bool]$Config.Collector.Enabled){return [pscustomobject]@{Sent=$false;Skipped=$true;Reason='Collector disabled'}}
    $url=([string]$Config.Collector.Url).TrimEnd('/') + '/api/v1/ingest'
    $key=Get-DRSCollectorApiKey $Config
    if([string]::IsNullOrWhiteSpace($key)){throw "Collector is enabled but API key environment variable '$($Config.Collector.ApiKeyEnvironmentVariable)' is empty."}

    $headers=@{'X-DRS-API-Key'=$key}
    $body=$Payload|ConvertTo-Json -Depth 60 -Compress
    try{
        $args=@{
            Uri=$url;Method='Post';Headers=$headers;ContentType='application/json';Body=$body;
            TimeoutSec=[int]$Config.Collector.TimeoutSeconds;ErrorAction='Stop'
        }
        if([bool]$Config.Collector.SkipCertificateCheck){$args.SkipCertificateCheck=$true}
        $r=Invoke-RestMethod @args
        return [pscustomobject]@{Sent=$true;Skipped=$false;Reason='';Response=$r}
    }catch{
        if(-not (Test-Path $SpoolRoot)){New-Item -ItemType Directory $SpoolRoot -Force|Out-Null}
        $name='pending-{0}-{1}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),([guid]::NewGuid().ToString('N'))
        $path=Join-Path $SpoolRoot $name
        $body|Set-Content $path -Encoding UTF8
        if($LogPath){Write-DRSLog -LogPath $LogPath -Level WARN -Message "Collector upload failed; payload spooled to $path" -Data @{error=$_.Exception.Message}}
        return [pscustomobject]@{Sent=$false;Skipped=$false;Reason=$_.Exception.Message;SpoolPath=$path}
    }
}

function Send-DRSPendingSpool {
    param($Config,[string]$SpoolRoot,[string]$LogPath)
    if(-not [bool]$Config.Collector.Enabled -or -not (Test-Path $SpoolRoot)){return @()}
    $key=Get-DRSCollectorApiKey $Config
    if([string]::IsNullOrWhiteSpace($key)){return @()}
    $url=([string]$Config.Collector.Url).TrimEnd('/') + '/api/v1/ingest'
    $headers=@{'X-DRS-API-Key'=$key}
    $results=@()
    foreach($f in @(Get-ChildItem $SpoolRoot -Filter 'pending-*.json' -File -ErrorAction SilentlyContinue|Sort-Object CreationTime)){
        try{
            $args=@{Uri=$url;Method='Post';Headers=$headers;ContentType='application/json';Body=(Get-Content $f.FullName -Raw);TimeoutSec=[int]$Config.Collector.TimeoutSeconds;ErrorAction='Stop'}
            if([bool]$Config.Collector.SkipCertificateCheck){$args.SkipCertificateCheck=$true}
            $null=Invoke-RestMethod @args
            Remove-Item $f.FullName -Force
            $results += [pscustomobject]@{File=$f.Name;Sent=$true}
        }catch{
            $results += [pscustomobject]@{File=$f.Name;Sent=$false;Error=$_.Exception.Message}
            break
        }
    }
    return $results
}

Export-ModuleMember -Function *
