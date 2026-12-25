# Screenshots of the Windows sign-in window (WindowsSignInForm), with FAKE data only. States: no drive
# (off, on), off with no PCs, on with 1, 3 and 8 PCs, 8 other PCs (full), off here but on for another
# PC, a drive from PlugPass 1.1.1, a damaged list, a list from a newer PlugPass, a drive that can't be
# read, a rejected password, an error line, a long user name, 15-character PC names, and a PC whose name
# pretends to be this one.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\windows-signin.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# How the data is made: each "drive" is a temp folder, shown as "F:". The test build's enrol-windows
# puts a PC on it, with a made-up PC name (PLUGPASS_TEST_PCNAME), a fake password and that PC's own
# throwaway registry key (PLUGPASS_TEST_REGKEY, under HKCU\Software\PlugPassTest). The damaged, newer
# and 1.1.1 files are made from bytes here (docs/spec-several-pcs.md has the format).
#
# Safety: the window is only constructed and shown; no button is clicked, so nothing checks a password
# with Windows or installs the tile, and no admin rights are needed. PLUGPASS_HOME is a temp folder (the
# "installed tile" is a fake file there). The temp folder and the registry keys are deleted at the end,
# also after an error. Screenshots are written to -OutDir as <Prefix>_<state>_<scale>.png, and each
# window's size is printed; a window higher than this PC's screen is drawn without its title bar.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [double]$Scale = 1.0,
    [string]$Prefix = 'before',
    [string]$Exe = 'bin\test\PlugPass.exe'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace Win -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[Win.Dpi]::SetProcessDPIAware() | Out-Null
Add-Type -Namespace Win -Name Capture -MemberDefinition '[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);'

[Windows.Forms.Application]::EnableVisualStyles()   # as the app does
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('plugpass-ui-harness-' + [Guid]::NewGuid().ToString('N'))
$home_ = Join-Path $scratch 'home'
New-Item -ItemType Directory -Force $home_ | Out-Null
$env:PLUGPASS_HOME = $home_
$env:PLUGPASS_TEST_PCNAME = 'PC'
$testRoot = 'HKCU:\Software\PlugPassTest'
$regBase = 'ui-harness-' + [Guid]::NewGuid().ToString('N')
$regKeys = New-Object System.Collections.Generic.HashSet[string]
New-Item -ItemType Directory -Force $OutDir | Out-Null

$exePath = (Resolve-Path $Exe).Path
$asm = [Reflection.Assembly]::LoadFrom($exePath)
$flags = [Reflection.BindingFlags]'Instance,Static,NonPublic,Public'
$formType = $asm.GetType('PlugPass.WindowsSignInForm')
$ctor = $formType.GetConstructors($flags)[0]

$tileDir = Join-Path $home_ 'ProgramFiles\PlugPass'
function Set-Tile([bool]$On) {
    $dll = Join-Path $tileDir 'PlugPassCredProv.dll'
    if ($On) {
        New-Item -ItemType Directory -Force $tileDir | Out-Null
        Set-Content -Encoding ascii $dll 'fake tile for screenshots'
    }
    elseif (Test-Path $dll) { Remove-Item $dll }
}

function New-FakeDrive([string]$Name) {
    $root = Join-Path $scratch $Name
    New-Item -ItemType Directory -Force (Join-Path $root 'PlugPass') | Out-Null
    $root + '\'
}

# From here on this process (so the window too) and the test build are this fake PC.
function Use-Pc([string]$Key, [string]$Name) {
    $env:PLUGPASS_TEST_REGKEY = "$regBase-$Key"
    $env:PLUGPASS_TEST_PCNAME = $Name
    [void]$regKeys.Add($env:PLUGPASS_TEST_REGKEY)
}

# Turns Windows sign-in on for these PCs, in this order. A PC's registry key is named after it, so the
# same name is the same PC on every drive.
function Add-Pcs([string]$Root, [string[]]$Names) {
    foreach ($n in $Names) {
        Use-Pc ($n -replace '[^A-Za-z0-9-]', '_') $n
        'fake-password' | & $exePath enrol-windows $Root | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "enrol-windows failed for $n ($LASTEXITCODE)" }
    }
}

function Get-List([string]$Root) { Join-Path $Root 'PlugPass\windows.keys' }

function Get-Field($obj, $name) { $obj.GetType().GetField($name, $flags).GetValue($obj) }

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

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
        # Sizes first: buttons only grow, so a bigger font first would scale them twice.
        $form.Scale((New-Object Drawing.SizeF([float]$Scale, [float]$Scale)))
        foreach ($pair in $all) {
            $f = $pair[1]
            $pair[0].Font = New-Object Drawing.Font($f.FontFamily, [float]($f.Size * $Scale), $f.Style)
        }
    }
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(40, 40)
    $form.Show()
    Pump
    $path = Join-Path $OutDir ('{0}_{1}_{2}.png' -f $Prefix, $name, $Scale)
    $layout = $form.Controls[0]
    $need = $layout.GetPreferredSize((New-Object Drawing.Size($layout.Width, 0))).Height
    $size = '{0}x{1}' -f $form.Width, ($form.Height + [Math]::Max(0, $need - $layout.Height))
    if ($need -gt $layout.Height) {
        # Windows keeps a window no higher than this PC's screen: draw all the content, without a title bar.
        $pad = $form.Padding
        $form.AutoSize = $false
        $layout.Dock = 'None'
        $layout.Size = New-Object Drawing.Size($layout.Width, $need)
        Pump
        $bmp = New-Object Drawing.Bitmap(($layout.Width + $pad.Horizontal), ($need + $pad.Vertical))
        $g = [Drawing.Graphics]::FromImage($bmp); $g.Clear($form.BackColor)
        $layout.DrawToBitmap($bmp, (New-Object Drawing.Rectangle($pad.Left, $pad.Top, $layout.Width, $need)))
        $size += ' (content only)'
    }
    else {
        $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
        $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
        [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
        $g.ReleaseHdc($hdc)
    }
    $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); "$size  $path"
}

$user = 'alex'
$longUser = 'firstname-middlename-lastname-for-testing-long-local-account-names'   # 60+ characters
$me = 'DESK-STUDY'
$others = 'LAPTOP-RED', 'DESK-KITCHEN', 'LAPTOP-BLUE', 'DESK-ATTIC', 'MEDIA-PC', 'WORKSHOP', 'TABLET-GREEN', 'DESK-GARAGE'

try {
    # This PC has no enrolment: nothing on, or on for other PCs only.
    $off = New-FakeDrive 'off'
    $other = New-FakeDrive 'other'; Add-Pcs $other $others[0]
    $full = New-FakeDrive 'full'; Add-Pcs $full $others
    $trick = New-FakeDrive 'trick'; Add-Pcs $trick 'X (this PC)'
    $old = New-FakeDrive 'old'   # "PPWINKEY" | version 1 | reserved | enrolment ID | K
    $bytes = New-Object byte[] 64
    (New-Object Random 1).NextBytes($bytes)
    [Array]::Clear($bytes, 0, 16)
    [Text.Encoding]::ASCII.GetBytes('PPWINKEY').CopyTo($bytes, 0)
    $bytes[8] = 1
    [IO.File]::WriteAllBytes((Join-Path $old 'PlugPass\windows.key'), $bytes)
    $newer = New-FakeDrive 'newer'; Add-Pcs $newer $others[0]
    $bytes = [IO.File]::ReadAllBytes((Get-List $newer))
    $bytes[8] = 2
    [IO.File]::WriteAllBytes((Get-List $newer), $bytes)

    Set-Tile $false
    Use-Pc 'none' $me
    Shoot ($ctor.Invoke(@($null, $user))) 'signin_nodrive_off'
    Shoot ($ctor.Invoke(@($off, $user))) 'signin_off'
    Shoot ($ctor.Invoke(@($off, $user))) 'signin_error' {
        param($f) (Get-Field $f '_message').Text = "That isn't the Windows password for $user."
    }
    Shoot ($ctor.Invoke(@($off, $longUser))) 'signin_long_user'
    Shoot ($ctor.Invoke(@($other, $user))) 'signin_other_pc'
    Shoot ($ctor.Invoke(@($full, $user))) 'signin_full'
    Shoot ($ctor.Invoke(@($old, $user))) 'signin_old_drive'
    Shoot ($ctor.Invoke(@($newer, $user))) 'signin_newer'

    # This PC is on. It joins last, so the window has to move it to the top.
    Set-Tile $true
    $on = New-FakeDrive 'on'; Add-Pcs $on $me
    $three = New-FakeDrive 'three'; Add-Pcs $three ($others[0..1] + $me)
    $eight = New-FakeDrive 'eight'; Add-Pcs $eight ($others[0..6] + $me)
    Use-Pc $me $me
    Shoot ($ctor.Invoke(@($null, $user))) 'signin_nodrive_on'
    Shoot ($ctor.Invoke(@($on, $user))) 'signin_on'
    Shoot ($ctor.Invoke(@($three, $user))) 'signin_3pcs'
    Shoot ($ctor.Invoke(@($eight, $user))) 'signin_8pcs'
    Shoot ($ctor.Invoke(@($trick, $user))) 'signin_trick_name'

    $damaged = New-FakeDrive 'damaged'; Add-Pcs $damaged $me
    $bytes = [IO.File]::ReadAllBytes((Get-List $damaged))
    [IO.File]::WriteAllBytes((Get-List $damaged), [byte[]]$bytes[0..49])
    Shoot ($ctor.Invoke(@($damaged, $user))) 'signin_damaged'

    $hold = [IO.File]::Open((Get-List $on), 'Open', 'Read', 'None')   # another program is using it
    try { Shoot ($ctor.Invoke(@($on, $user))) 'signin_unreadable' }
    finally { $hold.Dispose() }

    $long = New-FakeDrive 'long'; Add-Pcs $long 'WWWWWWWWWWWWWWW', 'ACCOUNTING-PC-2', 'RECEPTION-DESK1'
    Shoot ($ctor.Invoke(@($long, $user))) 'signin_long_names'

    # The tile records "Windows rejected this password" beside the PC's half.
    $rejected = New-FakeDrive 'rejected'; Add-Pcs $rejected 'REJECTED-PC'
    $signIn = Join-Path $testRoot "$($env:PLUGPASS_TEST_REGKEY)\SignIn"
    foreach ($id in (Get-Item $signIn).GetValueNames()) {
        New-ItemProperty $signIn -Name "$id.rejected" -PropertyType DWord -Value 1 | Out-Null
    }
    Shoot ($ctor.Invoke(@($rejected, $user))) 'signin_rejected'
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
    foreach ($k in $regKeys) { Remove-Item -Recurse -Force (Join-Path $testRoot $k) -ErrorAction SilentlyContinue }
    # The parent too, unless a test is using it.
    if ((Test-Path $testRoot) -and -not (Get-ChildItem $testRoot)) { Remove-Item $testRoot -ErrorAction SilentlyContinue }
}
