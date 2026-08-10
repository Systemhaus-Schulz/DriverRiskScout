Set-StrictMode -Version 2.0

function Get-DRSTimelineProp {
    param($Object,[string]$Name,$Default='')
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSDriverTimeline {
    param([string]$OutputDirectory)
    $events=[System.Collections.Generic.List[object]]::new()
    $sources=@(
      @{File='sysmon-driver-load-events.csv';Type='driver_loaded';Time='TimeCreated';Provider='Sysmon Event ID 6'},
      @{File='codeintegrity-events.csv';Type='code_integrity';Time='TimeCreated';Provider='Code Integrity'},
      @{File='driver-install-events.csv';Type='driver_installed';Time='TimeCreated';Provider='Driver install telemetry'},
      @{File='service-install-events.csv';Type='driver_service_installed';Time='TimeCreated';Provider='Service Control Manager'}
    )
    foreach($src in $sources){
        $path=Join-Path $OutputDirectory $src.File
        if(-not (Test-Path $path -PathType Leaf)){continue}
        foreach($r in @(Import-Csv $path)){
            $time='';foreach($candidate in @($src.Time,'UtcTime','Date','Timestamp')){$v=Get-DRSTimelineProp $r $candidate '';if($v){$time=[string]$v;break}}
            $eventId=[string](Get-DRSTimelineProp $r 'Id' (Get-DRSTimelineProp $r 'EventId' ''))
            $driver=[string](Get-DRSTimelineProp $r 'ImageLoaded' (Get-DRSTimelineProp $r 'FilePath' (Get-DRSTimelineProp $r 'Path' '')))
            $sha=[string](Get-DRSTimelineProp $r 'SHA256' '')
            $message=[string](Get-DRSTimelineProp $r 'Message' '')
            $signed=[string](Get-DRSTimelineProp $r 'Signed' '')
            $signature=[string](Get-DRSTimelineProp $r 'Signature' '')
            $signatureStatus=[string](Get-DRSTimelineProp $r 'SignatureStatus' '')
            $service=[string](Get-DRSTimelineProp $r 'ServiceName' (Get-DRSTimelineProp $r 'Service' ''))
            $events.Add([pscustomobject]@{
                Time=$time;Type=[string]$src.Type;Provider=[string]$src.Provider;EventId=$eventId;Driver=$driver;SHA256=$sha;
                Signed=$signed;Signature=$signature;SignatureStatus=$signatureStatus;Service=$service;Message=$message;SourceFile=[string]$src.File
            })|Out-Null
        }
    }
    return @($events|Sort-Object -Property @{Expression={try{[datetimeoffset]::Parse([string]$_.Time)}catch{[datetimeoffset]::MinValue}};Descending=$false})
}

function Add-DRSTimelineContextToFindings {
    param([AllowNull()][AllowEmptyCollection()][array]$Findings=@(),[AllowNull()][AllowEmptyCollection()][array]$Timeline=@())
    foreach($f in @($Findings)){
        $hits=@($Timeline|Where-Object {
            ([string]$_.SHA256 -and [string]$f.SHA256 -and [string]$_.SHA256 -ieq [string]$f.SHA256) -or
            ([string]$_.Driver -and [IO.Path]::GetFileName([string]$_.Driver) -ieq [string]$f.FileName)
        })
        $loads=@($hits|Where-Object Type -eq 'driver_loaded')
        $f|Add-Member -NotePropertyName TimelineEventCount -NotePropertyValue $hits.Count -Force
        $f|Add-Member -NotePropertyName TimelineLoadCount -NotePropertyValue $loads.Count -Force
        $f|Add-Member -NotePropertyName FirstObservedLoad -NotePropertyValue $(if($loads.Count){[string]$loads[0].Time}else{''}) -Force
        $f|Add-Member -NotePropertyName LastObservedLoad -NotePropertyValue $(if($loads.Count){[string]$loads[-1].Time}else{''}) -Force
        $f
    }
}

Export-ModuleMember -Function *
