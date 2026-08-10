Set-StrictMode -Version 2.0

function Read-DRSJsonFile {
    param([string]$Path,$Default)
    if(-not (Test-Path $Path -PathType Leaf)){return $Default}
    try{return (Get-Content $Path -Raw|ConvertFrom-Json -AsHashtable -Depth 50)}catch{return $Default}
}

function Write-DRSJsonFile {
    param([string]$Path,$Value)
    $parent=Split-Path $Path -Parent
    if($parent -and -not (Test-Path $parent)){New-Item -ItemType Directory $parent -Force|Out-Null}
    $Value|ConvertTo-Json -Depth 50|Set-Content $Path -Encoding UTF8
}

function Update-DRSFileHistory {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),[string]$HistoryPath,[bool]$SuppressInitialChangeEvents=$true)
    $now=(Get-Date).ToString('o')
    $hadState=Test-Path $HistoryPath -PathType Leaf
    $old=Read-DRSJsonFile $HistoryPath @{}
    if($old -isnot [System.Collections.IDictionary]){$old=@{}}
    $current=@{};$changes=New-Object System.Collections.Generic.List[object]

    foreach($i in $Inventory){
        $key=[string]$i.PathKey;if(-not $key){$key=([string]$i.Path).ToLowerInvariant()}
        $prev=$null;if(@($old.Keys) -contains $key){$prev=$old[$key]}
        $first=if($prev -and $prev.first_seen){[string]$prev.first_seen}else{$now}
        $record=[ordered]@{
            path=[string]$i.Path;sha256=[string]$i.SHA256;file_version=[string]$i.FileVersion;company=[string]$i.Company;
            state=[string]$i.State;first_seen=$first;last_seen=$now
        }
        $current[$key]=$record
        if(-not $prev){
            if($hadState -or -not $SuppressInitialChangeEvents){
                $changes.Add([pscustomobject]@{Type='driver_new';Path=$record.path;Old='';New=$record.sha256;Timestamp=$now})|Out-Null
            }
        } elseif(([string]$prev.sha256) -ne $record.sha256){
            $changes.Add([pscustomobject]@{Type='driver_hash_changed';Path=$record.path;Old=[string]$prev.sha256;New=$record.sha256;Timestamp=$now})|Out-Null
        } elseif(([string]$prev.state) -ne $record.state){
            $changes.Add([pscustomobject]@{Type='driver_state_changed';Path=$record.path;Old=[string]$prev.state;New=$record.state;Timestamp=$now})|Out-Null
        }
    }
    foreach($k in $old.Keys){
        if(-not $current.ContainsKey($k)){
            $p=$old[$k]
            $changes.Add([pscustomobject]@{Type='driver_removed';Path=[string]$p.path;Old=[string]$p.sha256;New='';Timestamp=$now})|Out-Null
        }
    }
    Write-DRSJsonFile $HistoryPath $current
    return [pscustomobject]@{History=$current;Changes=$changes.ToArray()}
}

function Compare-DRSProtectionState {
    param($Current,[string]$StatePath)
    $now=(Get-Date).ToString('o')
    $old=Read-DRSJsonFile $StatePath @{}
    $props=@(
      'HVCIRegistryEnabled','VBSRuntimeStatus','VulnerableDriverBlocklistEnabled','SecureBoot',
      'DefenderAntivirusEnabled','DefenderTamperProtection','VulnerableSignedDriverASRState'
    )
    $changes=New-Object System.Collections.Generic.List[object]
    foreach($p in $props){
        $new=[string]$Current.$p
        $oldv=if(@($old.Keys) -contains $p){[string]$old[$p]}else{''}
        if($oldv -and $oldv -ne $new){
            $severity='Info'
            if($p -in @('HVCIRegistryEnabled','VulnerableDriverBlocklistEnabled','DefenderAntivirusEnabled','DefenderTamperProtection') -and $new -match 'False|Disabled|Not configured'){
                $severity='Critical'
            }
            $changes.Add([pscustomobject]@{Type='protection_changed';Protection=$p;Old=$oldv;New=$new;Severity=$severity;Timestamp=$now})|Out-Null
        }
    }
    $store=[ordered]@{};foreach($p in $props){$store[$p]=[string]$Current.$p}
    Write-DRSJsonFile $StatePath $store
    return $changes.ToArray()
}


function Compare-DRSSecurityProductState {
    param([AllowNull()][AllowEmptyCollection()][array]$Products=@(),[string]$StatePath,[bool]$SuppressInitialChangeEvents=$true)
    $now=(Get-Date).ToString('o')
    $hadState=Test-Path $StatePath -PathType Leaf
    $old=Read-DRSJsonFile $StatePath @{}
    if($old -isnot [System.Collections.IDictionary]){$old=@{}}
    $current=@{}
    foreach($p in @($Products)){
        if(-not [bool]$p.Active){continue}
        $current[[string]$p.Product]=[ordered]@{
            active=[bool]$p.Active;confidence=[int]$p.Confidence;versions=[string]$p.Versions;evidence=[string]$p.Evidence
        }
    }
    $changes=New-Object System.Collections.Generic.List[object]
    foreach($name in $current.Keys){
        if(-not (@($old.Keys) -contains $name)){
            if($hadState -or -not $SuppressInitialChangeEvents){
                $changes.Add([pscustomobject]@{Type='security_product_added';Product=$name;Old='';New='Active';Severity='Info';Timestamp=$now})|Out-Null
            }
        }
    }
    foreach($name in $old.Keys){
        if(-not $current.ContainsKey($name)){
            $changes.Add([pscustomobject]@{Type='security_product_removed';Product=$name;Old='Active';New='Missing/inactive';Severity='High';Timestamp=$now})|Out-Null
        }
    }
    Write-DRSJsonFile $StatePath $current
    return $changes.ToArray()
}

Export-ModuleMember -Function *
