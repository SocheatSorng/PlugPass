# Screenshots of the "save after login" window (SaveLoginForm), with FAKE data only.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\save-login.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# The window is only shown and closed: Save is never clicked, and nothing touches a drive or a
# vault. PLUGPASS_HOME points at a temp folder anyway. Use a fresh process per run so a rebuilt exe
# is loaded. Screenshots are written to -OutDir as <Prefix>_<state>.png.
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
$questionType = $asm.GetType('PlugPass.SaveQuestion')
$formCtor = $asm.GetType('PlugPass.SaveLoginForm').GetConstructors($flags)[0]

function New-Question([string]$Site, [string]$Inside, [string]$Username, [bool]$IsUpdate) {
    $q = [Activator]::CreateInstance($questionType, $true)
    $questionType.GetField('Site', $flags).SetValue($q, $Site)
    $questionType.GetField('Inside', $flags).SetValue($q, $Inside)
    $questionType.GetField('Username', $flags).SetValue($q, $Username)
    $questionType.GetField('IsUpdate', $flags).SetValue($q, $IsUpdate)
    $q
}

function Get-Field($obj, $name) { $obj.GetType().GetField($name, $flags).GetValue($obj) }

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

function Shoot($form, $name, [scriptblock]$Prepare) {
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
    if ($Prepare) { & $Prepare $form; Pump }
    # PrintWindow draws the window itself, so other windows on top of it don't end up in the picture.
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc)
    $path = Join-Path $OutDir "${Prefix}_$name.png"; $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path   # closing without Save: the answer is "Not now"
}

$longUser = 'firstname.middlename.lastname.department.team@example-company.com'   # 60+ characters
$longSite = 'accounts.a-very-long-subdomain-name-for-testing.example-organisation.co.uk'

try {
    Shoot ($formCtor.Invoke(@(New-Question 'github.com' $null 'octocat@example.com' $false))) 'new'
    Shoot ($formCtor.Invoke(@(New-Question 'github.com' $null 'octocat@example.com' $true))) 'update'
    Shoot ($formCtor.Invoke(@(New-Question 'github.com' $null $null $false))) 'no_username'
    Shoot ($formCtor.Invoke(@(New-Question 'github.com' $null $null $false))) 'no_username_typed' {
        param($f) (Get-Field $f '_username').Text = 'octocat'
    }
    Shoot ($formCtor.Invoke(@(New-Question 'login.example' 'news.example' 'octocat@example.com' $false))) 'frame'
    Shoot ($formCtor.Invoke(@(New-Question $longSite $null $longUser $false))) 'long_new'
    Shoot ($formCtor.Invoke(@(New-Question $longSite 'news.a-very-long-publisher-name-for-testing.example' $longUser $true))) 'long_update_frame'
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
