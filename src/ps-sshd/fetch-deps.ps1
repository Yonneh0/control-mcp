# Recreates the vendored dependency tree (libssh + OpenSSL, static x64).
# Idempotent: safe to re-run; existing checkouts are reused and updated only
# if --update is passed. The tree lives in vendor/ and is gitignored.
param(
    [switch]$Update
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vendor = Join-Path $root 'vendor'
$vcpkg = Join-Path $vendor 'vcpkg'
New-Item -ItemType Directory -Force -Path $vendor | Out-Null

if (-not (Test-Path (Join-Path $vcpkg '.git'))) {
    Write-Host "cloning vcpkg (shallow) into $vcpkg"
    git clone --depth 1 https://github.com/microsoft/vcpkg $vcpkg
} elseif ($Update) {
    Write-Host "updating vcpkg checkout"
    git -C $vcpkg pull --ff-only
}

if (-not (Test-Path (Join-Path $vcpkg 'vcpkg.exe'))) {
    Write-Host "bootstrapping vcpkg"
    & (Join-Path $vcpkg 'bootstrap-vcpkg.bat')
    if ($LASTEXITCODE -ne 0) { throw "vcpkg bootstrap failed ($LASTEXITCODE)" }
}

Write-Host "building libssh (static, x64-windows-static) - OpenSSL is pulled in as a dependency"
& (Join-Path $vcpkg 'vcpkg.exe') install libssh:x64-windows-static
if ($LASTEXITCODE -ne 0) { throw "vcpkg install libssh failed ($LASTEXITCODE)" }

Write-Host "deps ready:"
Write-Host ("  headers/libs : " + (Join-Path $vcpkg 'installed\x64-windows-static'))
Write-Host ("  configure with: cmake -B build -DCMAKE_TOOLCHAIN_FILE=vendor\vcpkg\scripts\buildsystems\vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static")