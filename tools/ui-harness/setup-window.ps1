# Screenshots of the setup window (SetupForm) and the change-PIN window (ChangePinForm), with FAKE
# data only: no drive plugged in, a fake new drive, a fake drive that is already a key, an error line,
# and (run as the "installed copy") the "Windows sign-in tile is from an older PlugPass" row.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\setup-window.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# Safety: the setup window lists removable drives when it opens, so this script refuses to run while
# any USB drive is plugged in (it never reads one). The "drives" shown are temp folders with an empty
# fake key file, renamed "F:" on screen. PLUGPASS_HOME points at a temp folder, so the "install"
# state and the fake sign-in tile live there too; the installed-copy run loads a copy of the exe from
# that temp folder. No button is clicked: nothing installs, elevates or writes a key.
# Screenshots are written to -OutDir as <Prefix>_<state>_<scale>.png.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [double]$Scale = 1.0,
    [string]$Prefix = 'before',
    [string]$Exe = 'bin\test\PlugPass.exe',
    [switch]$InstalledCopy   # internal: the second run, as the installed copy with an older tile
)
$ErrorActionPreference = 'Stop'

$usb = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Removable' })
if ($usb.Count -gt 0) {
    $names = ($usb | ForEach-Object { $_.Name }) -join ', '
    throw ('A removable drive is plugged in (' + $names + '). Unplug it first: the setup window would list it.')
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace Win -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[Win.Dpi]::SetProcessDPIAware() | Out-Null
Add-Type -Namespace Win -Name Capture -MemberDefinition '[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);'

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('plugpass-ui-harness-' + [Guid]::NewGuid().ToString('N'))
$home_ = Join-Path $scratch 'home'
New-Item -ItemType Directory -Force $home_ | Out-Null
$env:PLUGPASS_HOME = $home_
New-Item -ItemType Directory -Force $OutDir | Out-Null
$exePath = (Resolve-Path $Exe).Path

if ($InstalledCopy) {
    # The installed copy: the exe in PLUGPASS_HOME\Programs\PlugPass, and a fake sign-in tile in
    # PLUGPASS_HOME\ProgramFiles\PlugPass without the matching admin copy (so the tile is "older").
    $programs = Join-Path $home_ 'Programs\PlugPass'
    New-Item -ItemType Directory -Force $programs | Out-Null
    Copy-Item $exePath (Join-Path $programs 'PlugPass.exe')
    $exePath = Join-Path $programs 'PlugPass.exe'
    $tile = Join-Path $home_ 'ProgramFiles\PlugPass'
    New-Item -ItemType Directory -Force $tile | Out-Null
    Set-Content -Encoding ascii (Join-Path $tile 'PlugPassCredProv.dll') 'fake tile for screenshots'
}

$asm = [Reflection.Assembly]::LoadFrom($exePath)
$flags = [Reflection.BindingFlags]'Instance,Static,NonPublic,Public'
$setupType = $asm.GetType('PlugPass.SetupForm')
$itemType = $asm.GetType('PlugPass.SetupForm+DriveItem')
$changeCtor = $asm.GetType('PlugPass.ChangePinForm').GetConstructors($flags)[0]

# A fake "drive": a temp folder, optionally with an empty file where the key would be.
function New-FakeDrive([string]$Name, [bool]$WithKey) {
    $root = Join-Path $scratch $Name
    New-Item -ItemType Directory -Force (Join-Path $root 'PlugPass') | Out-Null
    if ($WithKey) { Set-Content -Encoding ascii (Join-Path $root 'PlugPass\plugpass.ppkey') 'fake' }
    $root + '\'
}

function New-DriveItem([string]$Root, [string]$Label) {
    $item = [Runtime.Serialization.FormatterServices]::GetUninitializedObject($itemType)
    $itemType.GetField('Root', $flags).SetValue($item, $Root)
    $itemType.GetField('_label', $flags).SetValue($item, $Label)
    $item
}

function Get-Field($obj, $name) { $obj.GetType().GetField($name, $flags).GetValue($obj) }

# Puts fake drives in the list (the window found none) and picks the first.
function Set-Drives($form, [object[]]$items) {
    $box = Get-Field $form '_drives'
    $box.Items.Clear()
    foreach ($i in $items) { [void]$box.Items.Add($i) }
    $box.SelectedIndex = 0
}

function Show-Message($form, [string]$text, [bool]$problem) {
    $setupType.GetMethod('ShowMessage', $flags).Invoke($form, @($text, $problem))
}

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

# Shows a temp folder as "F:" in every label, so the pictures look like a real drive.
function Hide-TempPaths($c) {
    $t = $c.Text
    if ($t -and $t.Contains($scratch)) {
        $c.Text = [regex]::Replace($t, [regex]::Escape($scratch) + '\\[^\\ ]+\\?', 'F:')
    }
    foreach ($k in $c.Controls) { Hide-TempPaths $k }
}

function Shoot($form, $name, [scriptblock]$Prepare) {
    if ($Prepare) { & $Prepare $form }
    Hide-TempPaths $form
    if ($Scale -ne 1.0) {   # simulate a bigger display scale: grow every font and control
        $all = New-Object System.Collections.ArrayList
        $stack = New-Object System.Collections.Stack; $stack.Push($form)
        while ($stack.Count) {
            $c = $stack.Pop()
            [void]$all.Add(@($c, $c.Font))
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        foreach ($pair in $all) {
            $f = $pair[1]
            $pair[0].Font = New-Object Drawing.Font($f.FontFamily, [float]($f.Size * $Scale), $f.Style)
        }
        $form.Scale((New-Object Drawing.SizeF([float]$Scale, [float]$Scale)))
    }
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(40, 40)
    $form.Show()
    Pump
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc)
    $path = Join-Path $OutDir ('{0}_{1}_{2}.png' -f $Prefix, $name, $Scale)
    $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path
}

function New-Setup { $setupType.GetConstructors($flags)[0].Invoke(@()) }

try {
    $fresh = New-FakeDrive 'fresh' $false
    $keyed = New-FakeDrive 'keyed' $true
    $freshItem = New-DriveItem $fresh 'F:  USB DRIVE, 7.5 GB'
    $keyedItem = New-DriveItem $keyed 'F:  PLUGPASS, 7.5 GB'
    $longItem = New-DriveItem $fresh 'F:  A VERY LONG VOLUME LABEL FOR TESTING THE BOX WIDTH, 1863.0 GB'

    if (-not $InstalledCopy) {
        Shoot (New-Setup) 'setup_nodrive'
        Shoot (New-Setup) 'setup_new' { param($f) Set-Drives $f @($freshItem) }
        Shoot (New-Setup) 'setup_error' {
            param($f) Set-Drives $f @($freshItem); Show-Message $f "The two PINs don't match." $true
        }
        Shoot (New-Setup) 'setup_haskey' { param($f) Set-Drives $f @($keyedItem) }
        Shoot (New-Setup) 'setup_longdrive' { param($f) Set-Drives $f @($longItem) }

        Shoot ($changeCtor.Invoke(@($keyed))) 'changepin_normal'
        Shoot ($changeCtor.Invoke(@($keyed))) 'changepin_error' {
            param($f) (Get-Field $f '_message').Text = 'Wrong current PIN. 5 tries left before the key is erased.'
        }

        # The second run, as the installed copy (another process: one exe per process).
        $me = $MyInvocation.MyCommand.Path
        & powershell -NoProfile -ExecutionPolicy Bypass -File $me -OutDir $OutDir -Scale $Scale -Prefix $Prefix -Exe $Exe -InstalledCopy
    }
    else {
        Shoot (New-Setup) 'setup_installed_tile_older' { param($f) Set-Drives $f @($keyedItem) }
        Shoot (New-Setup) 'setup_installed_tile_error' {
            param($f) Set-Drives $f @($freshItem)
            Show-Message $f "Couldn't update the Windows sign-in tile. It keeps working as it is." $true
        }
    }
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
