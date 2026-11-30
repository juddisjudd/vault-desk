$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Push-Location $root
try {
    cargo build --release -p vault-desk
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

    $meta = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
    $version = ($meta.packages | Where-Object name -eq "vault-desk").version

    $iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
    if (-not $iscc) {
        $iscc = @(
            (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
            (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
            (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
        ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $iscc) { throw "Inno Setup 6 was not found. Install it with: winget install JRSoftware.InnoSetup" }

    & $iscc "/DAppVersion=$version" "/DSourceExe=$root\target\release\vault-desk.exe" (Join-Path $root "installer\vault-desk.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }
    Get-Item (Join-Path $root "dist\VaultDesk-$version-setup-x64.exe")
}
finally {
    Pop-Location
}
