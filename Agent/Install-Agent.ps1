[CmdletBinding(SupportsShouldProcess)]
param(
  [string]$InstallPath='C:\Program Files\DriverRiskScout',
  [string]$DataPath='C:\ProgramData\DriverRiskScout',
  [string]$CollectorUrl='',
  [string]$ApiKey='',
  [string]$ScheduleTime='03:15',
  [switch]$NoScheduledTask
)
$ErrorActionPreference='Stop'
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
  throw 'Run this installer from an elevated PowerShell 7 session.'
}
$source=$PSScriptRoot
if($PSCmdlet.ShouldProcess($InstallPath,'Install DriverRiskScout agent')){
  New-Item -ItemType Directory $InstallPath -Force|Out-Null
  New-Item -ItemType Directory $DataPath -Force|Out-Null
  Copy-Item "$source\*" $InstallPath -Recurse -Force
  $cfgPath=Join-Path $InstallPath 'config\config.json'
  if(-not (Test-Path $cfgPath)){Copy-Item (Join-Path $InstallPath 'config\config.example.json') $cfgPath}
  if($CollectorUrl){
    $cfg=Get-Content $cfgPath -Raw|ConvertFrom-Json -AsHashtable -Depth 30
    $cfg.Mode='Agent';$cfg.Collector.Enabled=$true;$cfg.Collector.Url=$CollectorUrl
    $cfg|ConvertTo-Json -Depth 30|Set-Content $cfgPath -Encoding UTF8
  }
  if($ApiKey){[Environment]::SetEnvironmentVariable('DRS_COLLECTOR_API_KEY',$ApiKey,'Machine')}
  if(-not $NoScheduledTask){
    $parts=$ScheduleTime.Split(':');$hour=[int]$parts[0];$minute=[int]$parts[1]
    $action=New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument ('-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}" -ConfigPath "{1}"' -f (Join-Path $InstallPath 'DriverRiskScout.ps1'),$cfgPath)
    $trigger=New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.AddHours($hour).AddMinutes($minute))
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
    Register-ScheduledTask -TaskName 'DriverRiskScout Daily' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force|Out-Null
  }
  Write-Host "Installed to $InstallPath" -ForegroundColor Green
  Write-Host "Configuration: $cfgPath"
}
