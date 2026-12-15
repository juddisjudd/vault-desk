# Registers the passkey provider's identity package for a local build. Needs Developer Mode.
param([switch]$Remove, [ValidateSet("debug", "release")][string]$Build = "debug")
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
Get-AppxPackage VaultDesk.PasskeyProvider | Remove-AppxPackage
if ($Remove) { return }
$exeDir = Join-Path $root "target\$Build"
$package = Join-Path $root "target\passkey-package"
New-Item -ItemType Directory -Force $package | Out-Null
Copy-Item (Join-Path $root "packaging\AppxManifest.xml") $package
foreach ($dir in $package, $exeDir) { Copy-Item (Join-Path $root "assets\vault-desk.png") $dir }
Add-AppxPackage -Register (Join-Path $package "AppxManifest.xml") -ExternalLocation $exeDir
Get-AppxPackage VaultDesk.PasskeyProvider | Select-Object PackageFullName, InstallLocation
