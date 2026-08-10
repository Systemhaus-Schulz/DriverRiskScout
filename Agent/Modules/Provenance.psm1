Set-StrictMode -Version 2.0

function Get-DRSDriverProvenanceIndex {
    $index=@{}
    try{
        $rows=@(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop |
          Select-Object DeviceName,DeviceID,DeviceClass,DriverName,DriverVersion,DriverProviderName,InfName,DriverDate,Manufacturer,IsSigned,Signer)
        foreach($r in $rows){
            $leaf=''
            try{$leaf=[IO.Path]::GetFileName([string]$r.DriverName)}catch{}
            if([string]::IsNullOrWhiteSpace($leaf)){continue}
            $k=$leaf.ToLowerInvariant()
            if(-not $index.ContainsKey($k)){$index[$k]=New-Object System.Collections.ArrayList}
            [void]$index[$k].Add($r)
        }
    }catch{}
    return $index
}

function Add-DRSProvenance {
    param([AllowNull()][AllowEmptyCollection()][array]$Inventory=@(),[hashtable]$Index=@{})
    foreach($i in $Inventory){
        $name=[string]$i.FileName
        $matches=@()
        if($name -and $Index.ContainsKey($name.ToLowerInvariant())){$matches=@($Index[$name.ToLowerInvariant()])}
        [pscustomobject]@{
            Path=[string]$i.Path
            FileName=$name
            PnPMatchCount=$matches.Count
            DeviceNames=(@($matches|Select-Object -ExpandProperty DeviceName -Unique) -join ' | ')
            DeviceClasses=(@($matches|Select-Object -ExpandProperty DeviceClass -Unique) -join ',')
            Providers=(@($matches|Select-Object -ExpandProperty DriverProviderName -Unique) -join ',')
            Manufacturers=(@($matches|Select-Object -ExpandProperty Manufacturer -Unique) -join ',')
            InfNames=(@($matches|Select-Object -ExpandProperty InfName -Unique) -join ',')
            PnPDriverVersions=(@($matches|Select-Object -ExpandProperty DriverVersion -Unique) -join ',')
            DeviceIds=(@($matches|Select-Object -ExpandProperty DeviceID -Unique) -join ' | ')
            CurrentlyBound=($matches.Count -gt 0)
        }
    }
}

Export-ModuleMember -Function *
