$ErrorActionPreference = "Stop"
$go = if (Get-Command go -ErrorAction SilentlyContinue) { "go" } else { "C:\Users\mildf\.local\go\bin\go.exe" }
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Force -Path "bin" | Out-Null
    $cmds = @("openpqc", "pqcscan", "pqcprobe", "pqcpolicy", "pqcgate", "pqcevidence", "pqcverify", "pqcconform", "pqcbench", "sample-adapter")
    foreach ($c in $cmds) {
        Write-Host "Building bin/$c.exe ..."
        & $go build -trimpath -ldflags="-s -w" -o "bin/$c.exe" "./cmd/$c"
        if ($LASTEXITCODE -ne 0) { throw "build failed for $c" }
    }
    Write-Host "All $($cmds.Count) OpenPQC binaries built successfully!"
} finally {
    Pop-Location
}
