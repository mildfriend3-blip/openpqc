$ErrorActionPreference = "Stop"
$go = if (Get-Command go -ErrorAction SilentlyContinue) { "go" } else { "C:\Users\mildf\.local\go\bin\go.exe" }
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $targets = @(
        @{ OS = "linux";   Arch = "amd64"; Ext = "" },
        @{ OS = "darwin";  Arch = "arm64"; Ext = "" },
        @{ OS = "windows"; Arch = "amd64"; Ext = ".exe" }
    )
    $outBase = Join-Path $root "releases"
    foreach ($t in $targets) {
        $dir = Join-Path $outBase "openpqc-1.0.0-$($t.OS)-$($t.Arch)"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $env:GOOS = $t.OS
        $env:GOARCH = $t.Arch
        $env:CGO_ENABLED = "0"
        foreach ($c in @("openpqc", "pqcverify")) {
            Write-Host "Cross-building $c ($($t.OS)/$($t.Arch))..."
            & $go build -trimpath -ldflags="-s -w" -o (Join-Path $dir "$c$($t.Ext)") "./cmd/$c"
            if ($LASTEXITCODE -ne 0) { throw "cross-build failed for $c $($t.OS)/$($t.Arch)" }
        }
    }
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Write-Host "Cross-platform release binaries built in: $outBase"
} finally {
    Pop-Location
}
