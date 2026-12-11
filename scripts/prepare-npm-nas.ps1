param(
  [Parameter(Mandatory = $true)]
  [string]$Destination
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if (Test-Path $Destination) {
  Remove-Item -Recurse -Force $Destination
}
New-Item -ItemType Directory -Force -Path $Destination | Out-Null

# Copy only the clean Go source, licenses, and native/npm build files required
# by native/npm/Dockerfile (no .git, no state, no secrets, no tests).
Copy-Item "$RepoRoot\go.mod", "$RepoRoot\go.sum", "$RepoRoot\admin.html" -Destination $Destination
Get-ChildItem "$RepoRoot\*.go" | Where-Object { $_.Name -notlike "*_test.go" } | Copy-Item -Destination $Destination

foreach ($sub in @("cmd", "internal", "licenses", "native\npm")) {
  $srcDir = Join-Path $RepoRoot $sub
  $dstDir = Join-Path $Destination $sub
  New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
  Get-ChildItem -Path $srcDir -Recurse -File | Where-Object { $_.Name -notlike "*_test.go" } | ForEach-Object {
    $rel = $_.FullName.Substring($srcDir.Length).TrimStart('\', '/')
    $target = Join-Path $dstDir $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
    Copy-Item $_.FullName -Destination $target
  }
}

Write-Host "Prepared clean AegrailGate NPM build context at $Destination"
