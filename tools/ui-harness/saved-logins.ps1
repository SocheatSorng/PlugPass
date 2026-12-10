# Screenshots of the "Saved logins" window and the add/edit login dialog, with FAKE data only.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\saved-logins.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# Every vault is made in a new folder under %TEMP% (never a drive) with random keys and a fake
# passphrase, and PLUGPASS_HOME points at another temp folder. Use a fresh process per run so a
# rebuilt exe is loaded. Screenshots are written to -OutDir as <Prefix>_<state>.png.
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
$vaultType = $asm.GetType('PlugPass.Vault')
$entryType = $asm.GetType('PlugPass.LoginEntry')
$listCtor = $asm.GetType('PlugPass.SavedLoginsForm').GetConstructors($flags)[0]
$editCtor = $asm.GetType('PlugPass.LoginEditForm').GetConstructors($flags)[0]

function New-RandomBytes([int]$n) {
    $b = New-Object byte[] $n
    (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    , $b
}

# A new unlocked vault in its own temp folder, with fake logins. The window locks the vault when it
# closes, so every screenshot gets a fresh one.
$fakeLogins = @(
    @('https://github.com', 'alice', 'fake-password-1'),
    @('https://gitlab.com', 'alice.dev', 'fake-password-2'),
    @('https://www.example.com', 'bob.long.username@example.com', 'fake-password-3'),
    @('https://accounts.a-very-long-subdomain-name-for-testing.example-organisation.co.uk', 'dave', 'fake-password-4'),
    @('https://bank.example:8443', 'carol', 'fake-password-5'),
    @('https://mail.example.org', 'erin', 'fake-password-6'),
    @('https://shop.example.net', 'frank_the_shopper_with_a_rather_long_name@example.net', 'fake-password-7'),
    @('https://news.example.com', 'grace', 'fake-password-8')
)
$script:vaultCount = 0
function New-FakeVault([bool]$Empty) {
    $script:vaultCount++
    $root = Join-Path $scratch ('drive' + $script:vaultCount)
    New-Item -ItemType Directory -Force $root | Out-Null
    $create = $vaultType.GetMethod('Create', $flags)
    $vault = $create.Invoke($null, [object[]]@([string]$root, [byte[]](New-RandomBytes 16), [byte[]](New-RandomBytes 32), 'harness passphrase one'))
    if (-not $Empty) {
        $add = $vaultType.GetMethod('Add', $flags)
        foreach ($l in $fakeLogins) { $add.Invoke($vault, [object[]]$l) | Out-Null }
    }
    @([string]$root, $vault)
}

function Get-Field($obj, $name) { $obj.GetType().GetField($name, $flags).GetValue($obj) }

# Site checks (phase 11): writes a FAKE check file next to the fake vault, as if checks had run.
#   gone: hosts that look gone (3 failed days over 2+ weeks); weekly: the box; offline: the last check
#   couldn't reach the internet; newer: a file from a newer PlugPass (version byte 2).
$stateType = $asm.GetType('PlugPass.SiteState')
$historyType = $asm.GetType('PlugPass.HostHistory')
$storeType = $asm.GetType('PlugPass.SiteStore')
function Set-FakeSiteChecks($root, $vault, [string[]]$Gone = @(), [bool]$Weekly = $true, [bool]$Offline = $false, [bool]$Newer = $false) {
    $keys = $vaultType.GetMethod('SiteKeys', $flags).Invoke($vault, @())
    $state = [Activator]::CreateInstance($stateType, $true)
    $stateType.GetField('Weekly', $flags).SetValue($state, $Weekly)
    $now = [DateTime]::UtcNow
    $stateType.GetField('LastValidRun', $flags).SetValue($state, $now.AddDays(-1))
    $stateType.GetField('LastAttempt', $flags).SetValue($state, $(if ($Offline) { $now } else { $now.AddDays(-1) }))
    $stateType.GetField('LastAttemptValid', $flags).SetValue($state, -not $Offline)
    $hosts = $stateType.GetField('Hosts', $flags).GetValue($state)
    foreach ($h in $Gone) {
        $hist = [Activator]::CreateInstance($historyType, $true)
        $historyType.GetField('FirstFail', $flags).SetValue($hist, $now.AddDays(-20))
        $days = $historyType.GetField('FailDays', $flags).GetValue($hist)
        foreach ($d in @(-20, -13, -6)) { $days.Add($now.AddDays($d).Date) }
        $hosts.Add($h, $hist)
    }
    $storeType.GetMethod('Write', $flags).Invoke($null, [object[]]@([string]$root, $keys, $state)) | Out-Null
    if ($Newer) {
        $path = $storeType.GetMethod('PathFor', $flags).Invoke($null, @([string]$root))
        $b = [IO.File]::ReadAllBytes($path); $b[8] = 2; [IO.File]::WriteAllBytes($path, $b)
    }
}

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

# -Clip: keep only the part of the window inside that rectangle (what a small screen really shows).
function Shoot($form, $name, [scriptblock]$Prepare, [Drawing.Size]$Size, [Drawing.Rectangle]$Clip) {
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
    if ($Size -and -not $Size.IsEmpty) { $form.Size = $Size }
    Pump
    if ($Prepare) { & $Prepare $form; Pump }
    # PrintWindow draws the window itself, so other windows on top of it don't end up in the picture.
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc)
    if ($Clip -and -not $Clip.IsEmpty) {
        $keep = [Drawing.Rectangle]::Intersect($b, $Clip)
        $keep.Offset(-$b.X, -$b.Y)
        $cut = $bmp.Clone($keep, $bmp.PixelFormat); $g.Dispose(); $bmp.Dispose()
        $bmp = $cut; $g = [Drawing.Graphics]::FromImage($bmp)
    }
    $path = Join-Path $OutDir "${Prefix}_$name.png"; $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path
}

try {
    $v = New-FakeVault $false
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_normal'

    $v = New-FakeVault $false
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_search' { param($f) (Get-Field $f '_search').Text = 'git' }

    $v = New-FakeVault $false
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_selected' {
        param($f)
        $list = Get-Field $f '_list'
        $list.Items[2].Selected = $true
        $list.Focus() | Out-Null
    }

    $v = New-FakeVault $true
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_empty'

    # Site checks: two sites look gone; the filter on; the last check offline; a newer file.
    $v = New-FakeVault $false
    Set-FakeSiteChecks $v[0] $v[1] -Gone @('gitlab.com', 'mail.example.org')
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'sites_gone'

    $v = New-FakeVault $false
    Set-FakeSiteChecks $v[0] $v[1] -Gone @('gitlab.com', 'mail.example.org')
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'sites_gone_only' {
        param($f)
        $f.GetType().GetField('_goneOnly', $flags).SetValue($f, $true)
        $f.GetType().GetMethod('Fill', $flags).Invoke($f, @()) | Out-Null
    }

    $v = New-FakeVault $false
    Set-FakeSiteChecks $v[0] $v[1] -Weekly $false -Offline $true
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'sites_offline'

    $v = New-FakeVault $false
    Set-FakeSiteChecks $v[0] $v[1] -Newer $true
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'sites_newer'

    $v = New-FakeVault $false
    $area = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea   # stay on screen at big scales
    $big = New-Object Drawing.Size([Math]::Min([int](960 * $Scale), $area.Width - 80), [Math]::Min([int](600 * $Scale), $area.Height - 80))
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_large' $null $big

    $v = New-FakeVault $false
    $small = New-Object Drawing.Size(1, 1)   # shrinks to MinimumSize
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_min' $null $small

    # This screen's working area (e.g. 1366x728 at 150%): the window placed in its top-left corner
    # and asked to fill it, then cut to the area, so anything off screen is missing from the picture.
    $v = New-FakeVault $false
    Set-FakeSiteChecks $v[0] $v[1] -Gone @('gitlab.com', 'mail.example.org')
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'sites_gone_screen' { param($f) $f.Bounds = $area } ([Drawing.Size]::Empty) $area

    Shoot ($editCtor.Invoke(@($null))) 'edit_add'

    $e = [Activator]::CreateInstance($entryType, $true)
    $entryType.GetField('Id', $flags).SetValue($e, '00112233445566778899aabbccddeeff')
    $entryType.GetField('Origin', $flags).SetValue($e, 'https://accounts.a-very-long-subdomain-name-for-testing.example-organisation.co.uk')
    $entryType.GetField('Username', $flags).SetValue($e, 'bob.long.username@example.com')
    $entryType.GetField('Password', $flags).SetValue($e, 'fake-password-3')
    $entryType.GetField('Created', $flags).SetValue($e, '2026-01-02T03:04:05Z')
    $entryType.GetField('Updated', $flags).SetValue($e, '2026-11-20T10:00:00Z')
    Shoot ($editCtor.Invoke(@($e))) 'edit_edit'

    Shoot ($editCtor.Invoke(@($null))) 'edit_error' {
        param($f)
        (Get-Field $f '_site').Text = 'http://example.com'
        (Get-Field $f '_user').Text = 'alice'
        (Get-Field $f '_password').Text = 'fake-password-1'
        $f.GetType().GetMethod('Save', $flags).Invoke($f, @()) | Out-Null
    }
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
