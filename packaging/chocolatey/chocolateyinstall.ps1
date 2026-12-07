$ErrorActionPreference = 'Stop';
$packageName = 'relift'
$toolsDir   = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$url64      = 'https://github.com/ShahabAhmed01/relift/releases/download/v1.0.0/relift-windows-x86_64.zip'
$checksum64 = '13a65e4a5de5c1ba7dfdfa755c27de3ff396e1dfd6f5bcb53d15a37545431196'
$checksumType64 = 'sha256'

$packageArgs = @{
  packageName   = $packageName
  unzipLocation = $toolsDir
  fileType      = 'exe'
  url64bit      = $url64
  checksum64    = $checksum64
  checksumType64= $checksumType64
  validExitCodes= @(0)
  softwareName  = 'Relift'
}

Install-ChocolateyZipPackage @packageArgs

# Move the extracted binary into a tools subdirectory for Chocolatey layout
$extractedDir = Get-ChildItem -Path $toolsDir | Where-Object { $_.Name -like 'relift-*' } | Select-Object -First 1
if ($extractedDir) {
  Move-Item -Path "$($extractedDir.FullName)\*" -Destination $toolsDir -Force
  Remove-Item -Path $extractedDir.FullName -Recurse -Force
}

Write-Output "Relift has been installed. Run 'relift --help' to get started."
