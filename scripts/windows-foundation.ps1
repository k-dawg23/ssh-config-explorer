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
Compress-Archive -Path $package -DestinationPath $zip
Expand-Archive -Path $zip -DestinationPath $extracted
$clean = Join-Path $extracted $name
$inventory = Get-ChildItem $clean -Name | Sort-Object
$expected = @('LICENSE', 'README.md', 'ssh-config-explorer.exe', 'THIRD-PARTY-NOTICES.txt') | Sort-Object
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
