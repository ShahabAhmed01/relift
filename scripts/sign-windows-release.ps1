param(
    [Parameter(Mandatory = $true)]
    [string]$TargetPath,
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$target = (Resolve-Path -LiteralPath $TargetPath).Path
if (-not [System.IO.File]::Exists($target)) {
    throw "Signing target is not a file: $target"
}
$extension = [System.IO.Path]::GetExtension($target).ToLowerInvariant()
if ($extension -notin @(".exe", ".msi")) {
    throw "Authenticode target must be an .exe or .msi, not $extension`: $target"
}

function Find-SignTool {
    if (-not [string]::IsNullOrEmpty($env:SIGNTOOL_PATH)) {
        return (Resolve-Path -LiteralPath $env:SIGNTOOL_PATH).Path
    }

    $command = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        return $command.Source
    }

    $sdkRoots = @(
        (Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"),
        (Join-Path $env:ProgramFiles "Windows Kits\10\bin")
    )
    $candidates = foreach ($root in $sdkRoots) {
        if (Test-Path -LiteralPath $root) {
            Get-ChildItem -LiteralPath $root -Filter "signtool.exe" -File -Recurse |
                Where-Object { $_.Directory.Name -eq "x64" }
        }
    }
    $selected = $candidates | Sort-Object -Property FullName -Descending | Select-Object -First 1
    if ($null -eq $selected) {
        throw "signtool.exe was not found. Install the Windows SDK or set SIGNTOOL_PATH."
    }
    return $selected.FullName
}

$signTool = Find-SignTool
if (-not $VerifyOnly) {
    if ($env:RELIFT_WINDOWS_SIGNING_ENABLED -ne "true") {
        throw "Windows signing was requested before signing material was prepared."
    }
    $certPath = Join-Path $env:RUNNER_TEMP "relift-release-signing\codesign.pfx"
    if (-not [System.IO.File]::Exists($certPath)) {
        throw "Windows signing certificate is missing: $certPath"
    }

    & $signTool sign /f $certPath /p $env:PFX_PASSWORD `
        /fd SHA256 /td SHA256 /tr "http://timestamp.digicert.com" /v $target
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticode signing failed for $target with exit code $LASTEXITCODE."
    }
}

& $signTool verify /pa /v $target
if ($LASTEXITCODE -ne 0) {
    throw "Authenticode verification failed for $target with exit code $LASTEXITCODE."
}
Write-Host "Verified Authenticode signature: $target"
