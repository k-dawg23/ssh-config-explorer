$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$name = 'ssh-config-explorer-foundation-windows-amd64'
$stage = Join-Path $env:RUNNER_TEMP "stage-$name"
$extracted = Join-Path $env:RUNNER_TEMP "extract-$name"
$package = Join-Path $stage $name
$zip = "build/$name.zip"
$receipt = 'build/windows-foundation-sha256.txt'

New-Item -ItemType Directory $package -Force | Out-Null
Copy-Item build/ssh-config-explorer.exe, README.md, LICENSE, THIRD-PARTY-NOTICES.txt -Destination $package
# Include notices for native startup objects and support libraries from the
# checksum-verified compiler. The archive carries only the application binary.
$toolchain = Split-Path -Parent (Split-Path -Parent $env:CC)
$nativeLicences = Join-Path $toolchain 'licenses'
$nativeNotices = Join-Path $package 'NATIVE-RUNTIME-NOTICES.txt'
@(
    'Windows compiler runtime notices'
    'Source: pinned AMD64 MinGW-w64 GCC 15.1.0 compiler archive'
) | Set-Content $nativeNotices
foreach ($notice in @(
    'mingw-w64/COPYING.MinGW-w64-runtime.txt',
    'mingw-w64/COPYING.MinGW-w64.txt',
    'gcc/COPYING.RUNTIME',
    'gcc/COPYING3',
    'winpthreads/COPYING'
)) {
    Add-Content $nativeNotices "`n--- $notice ---`n"
    Get-Content (Join-Path $nativeLicences $notice) | Add-Content $nativeNotices
}
Compress-Archive -Path $package -DestinationPath $zip
Expand-Archive -Path $zip -DestinationPath $extracted
$clean = Join-Path $extracted $name
$inventory = Get-ChildItem $clean -Name | Sort-Object
$expected = @('LICENSE', 'NATIVE-RUNTIME-NOTICES.txt', 'README.md', 'ssh-config-explorer.exe', 'THIRD-PARTY-NOTICES.txt') | Sort-Object
if (Compare-Object $inventory $expected) { throw "Unexpected sample inventory" }
$bin = Join-Path $clean 'ssh-config-explorer.exe'
$binaryHash = (Get-FileHash $bin -Algorithm SHA256).Hash
if ($binaryHash -ne (Get-FileHash build/ssh-config-explorer.exe -Algorithm SHA256).Hash) { throw "Extracted executable differs" }
$source = (git rev-parse HEAD).Trim()
@(
    "Source: $source"
    "Archive SHA-256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
    "Executable SHA-256: $binaryHash"
    'Inventory:'
    $inventory
) | Tee-Object -FilePath $receipt
