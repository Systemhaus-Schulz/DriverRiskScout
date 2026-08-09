[CmdletBinding(SupportsShouldProcess)]
param(
  [string]$InstallPath='C:\Program Files\DriverRiskScout',
  [string]$DataPath='C:\ProgramData\DriverRiskScout',
  [switch]$RemoveData,
  [switch]$RemoveApiKey
)
$ErrorActionPreference='Stop'
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
  throw 'Run from an elevated PowerShell session.'
}
if($PSCmdlet.ShouldProcess('DriverRiskScout','Uninstall')){
  Unregister-ScheduledTask -TaskName 'DriverRiskScout Daily' -Confirm:$false -ErrorAction SilentlyContinue
  if(Test-Path $InstallPath){Remove-Item $InstallPath -Recurse -Force}
  if($RemoveData -and (Test-Path $DataPath)){Remove-Item $DataPath -Recurse -Force}
  if($RemoveApiKey){[Environment]::SetEnvironmentVariable('DRS_COLLECTOR_API_KEY',$null,'Machine')}
  Write-Host 'DriverRiskScout agent uninstalled.' -ForegroundColor Green
}
