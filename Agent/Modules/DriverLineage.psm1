Set-StrictMode -Version 2.0

function Get-DRSLineageProp {
    param($Object,[string]$Name,$Default=$null)
    if($null -eq $Object){return $Default}
    try{$p=$Object.PSObject.Properties[$Name];if($p){return $p.Value}}catch{}
    return $Default
}

function ConvertTo-DRSLineageVersion {
    param([string]$Text)
    if([string]::IsNullOrWhiteSpace($Text)){return $null}
    $m=[regex]::Match($Text,'\d+(?:\.\d+){1,3}')
    if(-not $m.Success){return $null}
    try{
        $parts=@($m.Value.Split('.')|ForEach-Object{[int]$_})
        while($parts.Count -lt 4){$parts+=0}
        return [version]("{0}.{1}.{2}.{3}" -f $parts[0],$parts[1],$parts[2],$parts[3])
    }catch{return $null}
}

function New-DRSDriverLineage {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),[AllowNull()][AllowEmptyCollection()][array]$LatestBlockMatches=@())
    $latestSet=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach($m in @($LatestBlockMatches)){if($m.SHA256){[void]$latestSet.Add([string]$m.SHA256)}}
    $groups=@{}
    foreach($i in @($Inventory)){
        $orig=[string](Get-DRSLineageProp $i 'OriginalFilename' '')
        $file=[string](Get-DRSLineageProp $i 'FileName' '')
        $company=[string](Get-DRSLineageProp $i 'Company' '')
        $identity=$(if($orig){$orig}else{$file})
        $key=("$identity|$company").ToLowerInvariant()
        if(-not $groups.ContainsKey($key)){$groups[$key]=[System.Collections.Generic.List[object]]::new()}
        $groups[$key].Add($i)|Out-Null
    }
    $rows=[System.Collections.Generic.List[object]]::new()
    foreach($key in $groups.Keys){
        $items=@($groups[$key])
        $versions=[System.Collections.Generic.List[object]]::new()
        foreach($i in $items){
            $v=ConvertTo-DRSLineageVersion ([string](Get-DRSLineageProp $i 'FileVersion' ''))
            $versions.Add([pscustomobject]@{Item=$i;Version=$v})|Out-Null
        }
        $parsed=@($versions|Where-Object {$null -ne $_.Version}|Sort-Object Version -Descending)
        $newest=$(if($parsed.Count){[string]$parsed[0].Version}else{''})
        $uniqueVersions=@($items|ForEach-Object{[string](Get-DRSLineageProp $_ 'FileVersion' '')}|Where-Object{$_}|Sort-Object -Unique)
        $uniqueHashes=@($items|ForEach-Object{[string](Get-DRSLineageProp $_ 'SHA256' '')}|Where-Object{$_}|Sort-Object -Unique)
        $known=@($items|Where-Object{[string](Get-DRSLineageProp $_ 'LolDriversExact' 'False') -match 'True|1'})
        $ms=@($items|Where-Object{[string](Get-DRSLineageProp $_ 'MicrosoftBlocklistExact' 'False') -match 'True|1'})
        $latest=@($items|Where-Object{$latestSet.Contains([string](Get-DRSLineageProp $_ 'SHA256' ''))})
        $running=@($items|Where-Object{[string](Get-DRSLineageProp $_ 'Running' 'False') -match 'True|1'})
        $driverStore=@($items|Where-Object{[string](Get-DRSLineageProp $_ 'Sources' '') -match 'DriverStore'})
        $olderVuln=0
        foreach($x in $parsed){
            if($newest -and [string]$x.Version -ne $newest){
                $it=$x.Item;$sha=[string](Get-DRSLineageProp $it 'SHA256' '')
                if(([string](Get-DRSLineageProp $it 'LolDriversExact' 'False') -match 'True|1') -or
                   ([string](Get-DRSLineageProp $it 'MicrosoftBlocklistExact' 'False') -match 'True|1') -or $latestSet.Contains($sha)){$olderVuln++}
            }
        }
        $status=$(if($running.Count -and ($known.Count -or $ms.Count -or $latest.Count)){'Active vulnerable/blocked copy'}
            elseif($olderVuln -gt 0){'Historical vulnerable copy retained'}
            elseif($uniqueVersions.Count -gt 1){'Multiple versions'}
            else{'Single version'})
        $sample=$items[0]
        $rows.Add([pscustomobject]@{
            Identity=$(if((Get-DRSLineageProp $sample 'OriginalFilename' '')){[string](Get-DRSLineageProp $sample 'OriginalFilename' '')}else{[string](Get-DRSLineageProp $sample 'FileName' '')})
            Company=[string](Get-DRSLineageProp $sample 'Company' '')
            Copies=$items.Count
            UniqueVersions=$uniqueVersions.Count
            Versions=($uniqueVersions -join ', ')
            NewestVersion=$newest
            UniqueHashes=$uniqueHashes.Count
            RunningCopies=$running.Count
            DriverStoreCopies=$driverStore.Count
            LolDriversKnownCopies=$known.Count
            CoreMicrosoftBlockedCopies=$ms.Count
            LatestMicrosoftBlockedCopies=$latest.Count
            OlderVulnerableCopies=$olderVuln
            Status=$status
            Paths=(@($items|ForEach-Object{[string](Get-DRSLineageProp $_ 'Path' '')}) -join ' | ')
        })|Out-Null
    }
    return @($rows|Sort-Object @{Expression='OlderVulnerableCopies';Descending=$true},@{Expression='UniqueVersions';Descending=$true},Identity)
}

Export-ModuleMember -Function *
