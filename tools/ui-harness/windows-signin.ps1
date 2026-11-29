# Screenshots of the Windows sign-in window (WindowsSignInForm), with FAKE data only: opened without
# a drive (off, and on for some drive), for a fake drive that is off, on, or whose saved password
# Windows rejected, with an error line, and with a long user name.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\windows-signin.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# Safety: the window is only constructed and shown; no button is clicked, so nothing checks a
# password, installs the tile or enrols anything, and no admin rights are needed. PLUGPASS_HOME is a
# temp folder (the "installed tile" is a fake file there) and PLUGPASS_TEST_REGKEY names a test key
# that is only read, never created. The "drive" is a temp folder with a fake windows.key, shown as
# "F:". The user name is made up. Screenshots are written to -OutDir as <Prefix>_<state>_<scale>.png.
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

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('plugpass-ui-harness-' + [Guid]::NewGuid().ToString('N'))
$home_ = Join-Path $scratch 'home'
New-Item -ItemType Directory -Force $home_ | Out-Null
$env:PLUGPASS_HOME = $home_
$env:PLUGPASS_TEST_REGKEY = 'ui-harness-' + [Guid]::NewGuid().ToString('N')   # never created: reads find nothing
New-Item -ItemType Directory -Force $OutDir | Out-Null

$asm = [Reflection.Assembly]::LoadFrom((Resolve-Path $Exe))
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

function New-FakeDrive([string]$Name, [bool]$Enrolled) {
    $root = Join-Path $scratch $Name
    New-Item -ItemType Directory -Force (Join-Path $root 'PlugPass') | Out-Null
    if ($Enrolled) { Set-Content -Encoding ascii (Join-Path $root 'PlugPass\windows.key') 'fake' }
    $root + '\'
}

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

$user = 'alex'
$longUser = 'firstname-middlename-lastname-for-testing-long-local-account-names'   # 60+ characters
$rejected = 'Windows rejected the saved password (did you change it?). Type your current password and click Update.'

try {
    $off = New-FakeDrive 'off' $false
    $on = New-FakeDrive 'on' $true

    Set-Tile $false
    Shoot ($ctor.Invoke(@($null, $user))) 'signin_nodrive_off'
    Shoot ($ctor.Invoke(@($off, $user))) 'signin_off'
    Shoot ($ctor.Invoke(@($off, $user))) 'signin_error' {
        param($f) (Get-Field $f '_message').Text = "That isn't the Windows password for $user."
    }
    Shoot ($ctor.Invoke(@($off, $longUser))) 'signin_long_user'

    Set-Tile $true
    Shoot ($ctor.Invoke(@($null, $user))) 'signin_nodrive_on'
    Shoot ($ctor.Invoke(@($on, $user))) 'signin_on'
    # The rejected state needs a registry value; show its status line (text and warning colour, as
    # UpdateState sets them) on a fake "on" drive instead.
    Shoot ($ctor.Invoke(@($on, $user))) 'signin_rejected' {
        param($f) $st = Get-Field $f '_status'; $st.Text = $rejected; $st.ForeColor = [Drawing.Color]::FromArgb(157, 93, 0)
    }
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
