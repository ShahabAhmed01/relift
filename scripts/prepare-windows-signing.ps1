$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Keep private keys and the temporary Tauri override outside every artifact
# directory. The always-run cleanup step removes this directory on job exit.
$signingHome = Join-Path $env:RUNNER_TEMP "relift-release-signing"
$certPath = Join-Path $signingHome "codesign.pfx"
$configPath = Join-Path $signingHome "tauri-signing.json"
New-Item -ItemType Directory -Force -Path $signingHome | Out-Null

if ([string]::IsNullOrEmpty($env:CERT_PFX)) {
    if (-not [string]::IsNullOrEmpty($env:PFX_PASSWORD)) {
        throw "WINDOWS_CODESIGN_PFX_PASSWORD is set without WINDOWS_CODESIGN_CERT_PFX."
    }
    Write-Host "No Windows signing certificate configured; using unsigned artifacts."
    exit 0
}

$certBytes = [System.Convert]::FromBase64String($env:CERT_PFX)
if ($certBytes.Length -eq 0) {
    throw "The Windows signing certificate decoded to an empty file."
}
[System.IO.File]::WriteAllBytes($certPath, $certBytes)

$signerPath = Join-Path $env:GITHUB_WORKSPACE "scripts\sign-windows-release.ps1"
$config = @{
    bundle = @{
        windows = @{
            # Tauri invokes this for the app before packaging and for each
            # uninstaller/installer afterward. The signer verifies every call.
            signCommand = @{
                cmd = "pwsh.exe"
                args = @(
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy", "Bypass",
                    "-File", $signerPath,
                    "-TargetPath", "%1"
                )
            }
        }
    }
}
$json = $config | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($configPath, $json, [System.Text.UTF8Encoding]::new($false))

Add-Content -Path $env:GITHUB_ENV -Value "RELIFT_WINDOWS_SIGNING_ENABLED=true"
Add-Content -Path $env:GITHUB_ENV -Value "RELIFT_WINDOWS_SIGNING_CONFIG=$configPath"
Write-Host "Windows signing is configured; each signed PE/MSI will be verified."
