param([string]$OutFile = (Join-Path $HOME "vaultdesk-update-signing-key.pem"))

$ErrorActionPreference = "Stop"

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    $openssl = @("$env:ProgramFiles\Git\usr\bin\openssl.exe", "$env:ProgramFiles\Git\mingw64\bin\openssl.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $openssl) { throw "OpenSSL was not found. Install Git for Windows, or put openssl on PATH." }
if (Test-Path $OutFile) { throw "$OutFile already exists. Pick another path with -OutFile, or reuse that key." }

& $openssl genpkey -algorithm ed25519 -out $OutFile
if ($LASTEXITCODE -ne 0) { throw "Key generation failed." }

$der = [System.IO.Path]::GetTempFileName()
try {
    & $openssl pkey -in $OutFile -pubout -outform DER -out $der
    if ($LASTEXITCODE -ne 0) { throw "Could not read the public key." }
    $bytes = [System.IO.File]::ReadAllBytes($der)
    $public = [Convert]::ToBase64String($bytes[($bytes.Length - 32)..($bytes.Length - 1)])
}
finally {
    Remove-Item -LiteralPath $der -ErrorAction SilentlyContinue
}

Write-Output ""
Write-Output "Private signing key written to: $OutFile"
Write-Output "Public key: $public"
Write-Output ""
Write-Output "Next, from the repository folder:"
Write-Output "  Get-Content -Raw `"$OutFile`" | gh secret set UPDATE_SIGNING_KEY"
Write-Output "  gh variable set UPDATE_PUBLIC_KEY --body $public"
Write-Output ""
Write-Output "Back up the key file somewhere safe and offline. Anyone who has it can publish updates that VaultDesk will install."
