# Builds PlugPass. The helper app uses the C# compiler that ships with Windows (.NET Framework 4.8):
# no SDK needed.
#   bin\PlugPass.exe        the real helper app (ship this one)
#   bin\test\PlugPass.exe   test build (TESTHOOKS): adds options only the tests may use, such as
#                           PLUGPASS_HOME and --key-dir (a folder standing in for a USB drive).
#                           Never install or ship it.
#   bin\extension\          the Chrome/Edge/Brave extension, ready for "Load unpacked"
#   dist\PlugPass-<version>.zip  what users download: PlugPass.exe + extension\
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "C# compiler not found at $csc" }

$sources = Get-ChildItem (Join-Path $root 'host\src') -Filter *.cs | ForEach-Object { $_.FullName }
# Passphrase rules and "Suggest" (host\data\README.md credits the lists).
$resources = @('common-passwords.txt', 'eff-short-words.txt') |
    ForEach-Object { '/resource:' + (Join-Path $root "host\data\$_") + ",PlugPass.$_" }
$refs = '/r:System.dll', '/r:System.Core.dll', '/r:System.Security.dll',
        '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.Web.Extensions.dll'


# Windows sign-in tile (C++, needs Visual Studio 2022 Build Tools with the C++ workload).
#   bin\PlugPassCredProv.dll        the real tile
#   bin\test\PlugPassCredProv.dll   test variant (PLUGPASS_TESTHOOKS: PLUGPASS_KEY_DIR / PLUGPASS_HOME)
#   bin\test\credprov-harness.exe   loads a tile DLL like the sign-in screen does, signs nobody in
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = if (Test-Path $vswhere) { & $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -latest -property installationPath }
if (-not $vsPath) { throw 'C++ build tools not found: install Visual Studio 2022 Build Tools (C++ workload).' }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
$cflags = '/nologo /W4 /WX /EHsc /O2 /MT /GS /sdl /guard:cf /permissive- /std:c++17 /DUNICODE /D_UNICODE'
$cp = Join-Path $root 'credprov'
foreach ($v in @(@{ Out = 'bin'; Def = '' }, @{ Out = 'bin\test'; Def = '/DPLUGPASS_TESTHOOKS' })) {
    $obj = Join-Path $root ('obj\credprov\' + ($v.Out -replace '\\', '-'))
    New-Item -ItemType Directory -Force $obj | Out-Null
    # The tile is built first, so its output folder may not exist yet (a fresh checkout, as on CI).
    New-Item -ItemType Directory -Force (Join-Path $root $v.Out) | Out-Null
    $dll = Join-Path $root "$($v.Out)\PlugPassCredProv.dll"
    $cmd = "cl $cflags $($v.Def) /Fo`"$obj\\`" /LD `"$cp\src\provider.cpp`" `"$cp\src\winkey.cpp`" `"$cp\src\sessions.cpp`" " +
           "/link /DLL /DEF:`"$cp\src\credprov.def`" /OUT:`"$dll`" /GUARD:CF /DYNAMICBASE /NXCOMPAT /IMPLIB:`"$obj\credprov.lib`""
    cmd /c "call `"$vcvars`" >nul 2>&1 && $cmd" | Where-Object { $_ -notmatch '^(provider|winkey|sessions)\.cpp$|Creating library' }
    if ($LASTEXITCODE -ne 0) { throw "Sign-in tile build failed ($($v.Out))." }
    Write-Host "Built $dll"
}
$harnessObj = Join-Path $root 'obj\credprov\harness'
New-Item -ItemType Directory -Force $harnessObj | Out-Null
$harness = Join-Path $root 'bin\test\credprov-harness.exe'
cmd /c "call `"$vcvars`" >nul 2>&1 && cl $cflags /DPLUGPASS_TESTHOOKS /Fo`"$harnessObj\\`" `"$cp\harness\harness.cpp`" `"$cp\src\winkey.cpp`" `"$cp\src\sessions.cpp`" /link /OUT:`"$harness`"" |
    Where-Object { $_ -notmatch '^(harness|winkey|sessions)\.cpp$|Generating Code' }
if ($LASTEXITCODE -ne 0) { throw 'Harness build failed.' }
Write-Host "Built $harness"

# Helper app (after the tile: each build carries the hash of its own tile DLL).
foreach ($variant in @(@{ Dir = 'bin'; Define = $null }, @{ Dir = 'bin\test'; Define = '/define:TESTHOOKS' })) {
    $out = Join-Path $root $variant.Dir
    New-Item -ItemType Directory -Force $out | Out-Null
    # The SHA-256 of the sign-in tile built next to it: install-tile copies only that DLL into
    # Program Files (a DLL swapped in the per-user folder never reaches the sign-in screen).
    New-Item -ItemType Directory -Force (Join-Path $root 'obj') | Out-Null
    $tileHash = Join-Path $root ('obj\tile-' + ($variant.Dir -replace '\\', '-') + '.sha256')
    $hash = (Get-FileHash (Join-Path $out 'PlugPassCredProv.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($tileHash, $hash)
    $cscArgs = @('/nologo', '/target:winexe', '/optimize+', '/platform:anycpu', "/out:$out\PlugPass.exe") + $refs + $resources
    $cscArgs += "/resource:$tileHash,PlugPass.tile.sha256"
    if ($variant.Define) { $cscArgs += $variant.Define }
    & $csc @cscArgs $sources
    if ($LASTEXITCODE -ne 0) { throw "Build failed ($($variant.Dir))." }
    Write-Host "Built $out\PlugPass.exe"
}

$ext = Join-Path $root 'bin\extension'
if (Test-Path $ext) { Remove-Item -Recurse -Force $ext }
Copy-Item (Join-Path $root 'extension') $ext -Recurse
Write-Host "Built $ext"

# Release zip: the real exe + the extension, nothing from the test build.
$version = (Get-Content (Join-Path $root 'package.json') -Raw | ConvertFrom-Json).version
$stage = Join-Path $root 'dist\PlugPass'
$zip = Join-Path $root "dist\PlugPass-$version.zip"
if (Test-Path (Join-Path $root 'dist')) { Remove-Item -Recurse -Force (Join-Path $root 'dist') }
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item (Join-Path $root 'bin\PlugPass.exe') $stage
Copy-Item (Join-Path $root 'bin\PlugPassCredProv.dll') $stage
Copy-Item $ext (Join-Path $stage 'extension') -Recurse
# Entries named with '/' (the zip standard); Windows PowerShell's zip helpers write '\'.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
try {
    foreach ($f in Get-ChildItem $stage -Recurse -File) {
        $name = $f.FullName.Substring($stage.Length + 1).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $f.FullName, $name) | Out-Null
    }
} finally { $archive.Dispose() }
Remove-Item -Recurse -Force $stage
Write-Host "Built $zip"
