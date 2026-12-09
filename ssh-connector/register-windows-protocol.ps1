param(
  [Parameter(Mandatory)]
  [string]$Executable
)
$ErrorActionPreference = 'Stop'
$resolved = (Resolve-Path -LiteralPath $Executable).ProviderPath
if (-not (Test-Path -LiteralPath $resolved -PathType Leaf) -or
    [IO.Path]::GetFileName($resolved) -ne 'kawalops-ssh-connector.exe' -or
    $resolved.Contains('"') -or $resolved.Contains('%')) {
  throw 'Select the built kawalops-ssh-connector.exe.'
}
$protocol = 'HKCU:\Software\Classes\kawalops-ssh'
$command = Join-Path $protocol 'shell\open\command'
$value = '"{0}" "%1"' -f $resolved
if (Test-Path -LiteralPath $protocol) {
  if ((Test-Path -LiteralPath $command) -and (Get-Item -LiteralPath $command).GetValue('') -eq $value) {
    Write-Output 'KawalOps SSH protocol is already registered.'
    exit 0
  }
  throw 'A different kawalops-ssh handler is already registered. Review it before replacing it.'
}
New-Item -Path $protocol -Value 'URL:KawalOps Managed SSH' | Out-Null
New-ItemProperty -Path $protocol -Name 'URL Protocol' -Value '' -PropertyType String | Out-Null
New-Item -Path $command -Value $value -Force | Out-Null
Write-Output 'KawalOps SSH protocol registered for the current Windows user.'
