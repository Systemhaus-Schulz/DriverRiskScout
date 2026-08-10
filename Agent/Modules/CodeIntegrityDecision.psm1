Set-StrictMode -Version 2.0

function Get-DRSCIDecisionProp {
    param($Object,[string]$Name,$Default='')
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function New-DRSCodeIntegrityDecisions {
    param([AllowNull()][AllowEmptyCollection()][array]$Events=@())
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($e in @($Events)){
        $message=[string](Get-DRSCIDecisionProp $e 'Message' '')
        $level=[string](Get-DRSCIDecisionProp $e 'LevelDisplayName' (Get-DRSCIDecisionProp $e 'Level' ''))
        $id=[string](Get-DRSCIDecisionProp $e 'Id' (Get-DRSCIDecisionProp $e 'EventId' ''))
        $path=[string](Get-DRSCIDecisionProp $e 'FilePath' (Get-DRSCIDecisionProp $e 'Path' ''))
        if(-not $path){
            $m=[regex]::Match($message,'(?i)([A-Z]:\\[^\r\n"]+?\.sys)\b')
            if($m.Success){$path=$m.Groups[1].Value}
        }
        $decision='Observed'
        $confidence='Low'
        $reason='Code Integrity telemetry was observed, but no definitive allow/block wording was recognized.'
        if($message -match '(?i)would have been blocked|audit.+block'){
            $decision='AuditWouldBlock';$confidence='High';$reason='Code Integrity audit telemetry indicates the image would have been blocked under enforcement.'
        } elseif($message -match '(?i)blocked|failed to load|could not be loaded|unable to verify|signature.+invalid|not digitally signed|hash.+not valid'){
            $decision='BlockedOrSignatureFailure';$confidence='High';$reason='Code Integrity telemetry indicates a load/signature verification failure or block.'
        } elseif($level -match '(?i)error|warning' -and $message -match '(?i)signature|integrity|driver'){
            $decision='IntegrityWarning';$confidence='Medium';$reason='Warning/error telemetry references driver signature or code integrity.'
        } elseif($message -match '(?i)success|validated|verified'){
            $decision='VerifiedObservation';$confidence='Medium';$reason='Telemetry contains successful verification wording.'
        }
        $rows.Add([pscustomobject]@{
            Time=[string](Get-DRSCIDecisionProp $e 'TimeCreated' (Get-DRSCIDecisionProp $e 'Time' ''))
            EventId=$id
            Level=$level
            FilePath=$path
            FileName=$(if($path){[IO.Path]::GetFileName($path)}else{''})
            Decision=$decision
            Confidence=$confidence
            Reason=$reason
            Message=$message
        })|Out-Null
    }
    return $rows.ToArray()
}

function Add-DRSCodeIntegrityContextToPackages {
    param([AllowNull()][AllowEmptyCollection()][array]$Packages=@(),[AllowNull()][AllowEmptyCollection()][array]$Decisions=@())
    foreach($p in @($Packages)){
        $sys=@($p.SysFiles|ForEach-Object{[IO.Path]::GetFileName([string]$_)})
        $hits=@($Decisions|Where-Object {$_.FileName -and $sys -contains $_.FileName})
        $blocked=@($hits|Where-Object Decision -in @('BlockedOrSignatureFailure','AuditWouldBlock'))
        $p|Add-Member -NotePropertyName CodeIntegrityDecisionCount -NotePropertyValue $hits.Count -Force
        $p|Add-Member -NotePropertyName CodeIntegrityBlockOrAuditCount -NotePropertyValue $blocked.Count -Force
        $p|Add-Member -NotePropertyName CodeIntegrityLastDecision -NotePropertyValue $(if($hits.Count){[string]$hits[-1].Decision}else{''}) -Force
        $p
    }
}

Export-ModuleMember -Function *
