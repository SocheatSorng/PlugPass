# Screenshots of the PIN window (PinForm) and the account chooser (AccountForm), with FAKE data only:
# a normal sign-in, adding a key, a wrong-PIN error, the orange "tries left" warning, the
# reload-the-extension line (NativeHost.ReloadNotice), a 60+ character site and the account list.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\pin-window.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# The windows are only shown and closed: nothing is typed, no button is clicked, no key or drive is
# opened. PLUGPASS_HOME points at a temp folder anyway. Use a fresh process per run so a rebuilt exe
# is loaded. Screenshots are written to -OutDir as <Prefix>_<state>_<scale>.png.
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
New-Item -ItemType Directory -Force (Join-Path $scratch 'home') | Out-Null
$env:PLUGPASS_HOME = Join-Path $scratch 'home'
New-Item -ItemType Directory -Force $OutDir | Out-Null

$asm = [Reflection.Assembly]::LoadFrom((Resolve-Path $Exe))
$flags = [Reflection.BindingFlags]'Instance,Static,NonPublic,Public'
$questionType = $asm.GetType('PlugPass.PinQuestion')
$pinCtor = $asm.GetType('PlugPass.PinForm').GetConstructors($flags)[0]
$accountCtor = $asm.GetType('PlugPass.AccountForm').GetConstructors($flags)[0]
$nativeHost = $asm.GetType('PlugPass.NativeHost')
$reloadLine = $nativeHost.GetField('ReloadLine', $flags).GetValue($null)

function New-Question([string]$Site, [bool]$IsCreate, [int]$TriesLeft, [string]$Problem) {
    $q = [Activator]::CreateInstance($questionType, $true)
    $questionType.GetField('RpId', $flags).SetValue($q, $(if ($Site) { $Site } else { $null }))
    $questionType.GetField('IsCreate', $flags).SetValue($q, $IsCreate)
    $questionType.GetField('TriesLeft', $flags).SetValue($q, $TriesLeft)
    $questionType.GetField('Error', $flags).SetValue($q, $(if ($Problem) { $Problem } else { $null }))
    $q
}

# The reload line is read when the window is built, so set it before each constructor call.
function Set-Reload([bool]$On) {
    $nativeHost.GetField('ReloadNotice', $flags).SetValue($null, $(if ($On) { $reloadLine } else { $null }))
}

function New-Pin($Question, [bool]$Reload = $false) {
    Set-Reload $Reload
    $f = $pinCtor.Invoke(@($Question))
    Set-Reload $false
    $f
}

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

function Shoot($form, $name) {
    if ($Scale -ne 1.0) {   # simulate a bigger display scale: grow every font and control
        # Read every font first, then set them: setting a parent's font first would grow the
        # children that inherit it twice.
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
    # PrintWindow draws the window itself, so other windows on top of it don't end up in the picture.
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc)
    $path = Join-Path $OutDir ('{0}_{1}_{2}.png' -f $Prefix, $name, $Scale)
    $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path   # closed without a click: the answer is Cancel
}

$longSite = 'accounts.a-very-long-subdomain-name-for-testing.example-organisation.co.uk'   # 60+ characters
$wrong = 'Wrong PIN. 3 tries left.'

try {
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 8 $null)) 'pin_normal'
    Shoot (New-Pin (New-Question 'accounts.google.com' $true 8 $null)) 'pin_create'
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 3 $wrong)) 'pin_error'
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 2 $null)) 'pin_tries_left'
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 8 $null) $true) 'pin_reload'
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 1 $null) $true) 'pin_reload_tries_left'
    Shoot (New-Pin (New-Question 'accounts.google.com' $false 3 $wrong) $true) 'pin_reload_error'
    Shoot (New-Pin (New-Question $longSite $false 8 $null) $true) 'pin_long_site'
    Shoot (New-Pin (New-Question $null $false 8 $null)) 'pin_savedlogins'

    $accounts = [string[]]@('octocat@example.com', 'firstname.middlename.lastname.department.team@example-company.com', 'test.user@example.org')
    Shoot ($accountCtor.Invoke(@('accounts.google.com', $accounts))) 'account_normal'
    Shoot ($accountCtor.Invoke(@($longSite, $accounts))) 'account_long'
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
