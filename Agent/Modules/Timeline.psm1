Set-StrictMode -Version 2.0

function New-DRSDriverTimeline {
    param([string]$OutputDirectory)
    $events=New-Object System.Collections.Generic.List[object]
    $sources=@(
      @{File='sysmon-driver-load-events.csv';Type='driver_loaded';Time='TimeCreated'},
      @{File='codeintegrity-events.csv';Type='code_integrity';Time='TimeCreated'},
      @{File='driver-install-events.csv';Type='driver_installed';Time='TimeCreated'}
    )
    foreach($src in $sources){
        $path=Join-Path $OutputDirectory $src.File
        if(-not (Test-Path $path -PathType Leaf)){continue}
        foreach($r in @(Import-Csv $path)){
            $time='';$eventId='';$driver='';$sha256='';$message=''
            foreach($candidate in @($src.Time,'UtcTime','Date','Timestamp')){
                try{if($r.$candidate){$time=[string]$r.$candidate;break}}catch{}
            }
            try{$eventId=[string]$r.Id}catch{}
            if(-not $eventId){try{$eventId=[string]$r.EventId}catch{}}
            try{$driver=[string]$r.ImageLoaded}catch{}
            if(-not $driver){try{$driver=[string]$r.FilePath}catch{}}
            try{$sha256=[string]$r.SHA256}catch{}
            try{$message=[string]$r.Message}catch{}
            [void]$events.Add([pscustomobject]@{
                Time=$time
                Type=[string]$src.Type
                EventId=$eventId
                Driver=$driver
                SHA256=$sha256
                Message=$message
                SourceFile=[string]$src.File
            })
        }
    }
    return @($events|Sort-Object -Property @{Expression={try{[datetime]$_.Time}catch{[datetime]::MinValue}};Descending=$true})
}
Export-ModuleMember -Function *
