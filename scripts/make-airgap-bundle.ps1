$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path $root "airgap-bundle"
$zip = Join-Path $root "openpqc-airgap-bundle-v1.0.0.zip"

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
if (Test-Path $zip) { Remove-Item -Force $zip }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item -Recurse (Join-Path $root "bin") (Join-Path $stage "bin")
Copy-Item -Recurse (Join-Path $root "spec") (Join-Path $stage "spec")
Copy-Item -Recurse (Join-Path $root "policies") (Join-Path $stage "policies")
Copy-Item -Recurse (Join-Path $root "integrations") (Join-Path $stage "integrations")
Copy-Item (Join-Path $root "LICENSE") (Join-Path $stage "LICENSE")
Copy-Item (Join-Path $root "SECURITY.md") (Join-Path $stage "SECURITY.md")

$sums = Get-ChildItem -Path $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
    $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
    "$hash  $rel"
}
$sums | Set-Content -Encoding UTF8 (Join-Path $stage "SHA256SUMS")

Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
Remove-Item -Recurse -Force $stage
Write-Host "Air-gap bundle created: $zip"
