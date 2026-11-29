# Screenshots of the phase 9 windows (backup, restore, import), with FAKE data only: the recovery
# code window, the restore window (empty, with a problem), the new-vault window after a backup was
# chosen, and the Saved logins window with its new buttons.
#
# Run from the project folder, against the test build (or your own TESTHOOKS build):
#   .\build.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\backup.ps1 `
#       -OutDir <scratch folder> [-Scale 1.5] [-Prefix after] [-Exe bin\test\PlugPass.exe]
#
# Every vault is made in a new folder under %TEMP% (never a drive) with random keys and a fake
# passphrase, and PLUGPASS_HOME points at another temp folder. The recovery code shown is a new
# random one that opens nothing. Screenshots are written to -OutDir as <Prefix>_<state>.png.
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
$codeType = $asm.GetType('PlugPass.RecoveryCode')
$codeCtor = $asm.GetType('PlugPass.RecoveryCodeForm').GetConstructors($flags)[0]
$restoreCtor = $asm.GetType('PlugPass.RestoreForm').GetConstructors($flags)[0]
$createCtor = $asm.GetType('PlugPass.CreateVaultForm').GetConstructors($flags)[0]
$listCtor = $asm.GetType('PlugPass.SavedLoginsForm').GetConstructors($flags)[0]

function New-RandomBytes([int]$n) {
    $b = New-Object byte[] $n
    (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    , $b
}

$script:vaultCount = 0
function New-FakeVault {
    $script:vaultCount++
    $root = Join-Path $scratch ('drive' + $script:vaultCount)
    New-Item -ItemType Directory -Force $root | Out-Null
    $create = $vaultType.GetMethod('Create', $flags)
    $vault = $create.Invoke($null, [object[]]@([string]$root, [byte[]](New-RandomBytes 16), [byte[]](New-RandomBytes 32), 'harness passphrase one'))
    $add = $vaultType.GetMethod('Add', $flags)
    $add.Invoke($vault, [object[]]@('https://github.com', 'alice', 'fake-password-1')) | Out-Null
    $add.Invoke($vault, [object[]]@('https://www.example.com', 'bob', 'fake-password-2')) | Out-Null
    @([string]$root, $vault)
}

function Get-Field($obj, $name) { $obj.GetType().GetField($name, $flags).GetValue($obj) }
function Find-Control($form, $name) { $form.Controls.Find($name, $true)[0] }

function Pump { 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }

function Shoot($form, $name, [scriptblock]$Prepare, [Drawing.Size]$Size) {
    if ($Scale -ne 1.0) {   # simulate a bigger display scale: grow every control, then every font
        $all = New-Object System.Collections.ArrayList
        $stack = New-Object System.Collections.Stack; $stack.Push($form)
        while ($stack.Count) {
            $c = $stack.Pop()
            [void]$all.Add(@($c, $c.Font))
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        # Sizes first, as Windows' DPI scaling does: growing the fonts first would let auto-sized
        # buttons grow to the bigger text and then be scaled again (twice too big at 200%).
        $form.Scale((New-Object Drawing.SizeF([float]$Scale, [float]$Scale)))
        foreach ($pair in $all) {
            $f = $pair[1]
            $pair[0].Font = New-Object Drawing.Font($f.FontFamily, [float]($f.Size * $Scale), $f.Style)
        }
    }
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(40, 40)
    $form.Show()
    if ($Size -and -not $Size.IsEmpty) { $form.Size = $Size }
    Pump
    if ($Prepare) { & $Prepare $form; Pump }
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
    [void][Win.Capture]::PrintWindow($form.Handle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc)
    $path = Join-Path $OutDir "${Prefix}_$name.png"; $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path
}

try {
    [string]$code = $codeType.GetMethod('New', $flags).Invoke($null, @())
    [string]$file = Join-Path $scratch 'Backups\PlugPass-backup-2026-11-29.ppbackup'
    Shoot ($codeCtor.Invoke([object[]]@($file, $code, $false))) 'code_normal'
    Shoot ($codeCtor.Invoke([object[]]@($file, $code, $true))) 'code_same_drive'

    [string]$intro = 'Adds the backup''s logins to this drive. For a login saved in both, the newer password is kept. Nothing on the drive is deleted.'
    Shoot ($restoreCtor.Invoke([object[]]@($intro))) 'restore_empty'
    Shoot ($restoreCtor.Invoke([object[]]@($intro))) 'restore_typo' {
        param($f)
        (Find-Control $f 'file').Text = $file
        (Find-Control $f 'code').Text = '7QK2M-9XDA4-ABCDE-FGHJK-MNPQX'
        (Find-Control $f 'message').Text = 'That recovery code has a typo: check each character against what you wrote down.'
    }

    Shoot ($createCtor.Invoke(@([string](Join-Path $scratch 'new-drive')))) 'create_restore' {
        param($f)
        $note = Find-Control $f 'restoreNote'
        $note.Text = 'Create will also restore 42 logins from PlugPass-backup-2026-11-29.ppbackup.'
        $note.Visible = $true
    }

    $v = New-FakeVault
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_buttons'

    $v = New-FakeVault
    Shoot ($listCtor.Invoke(@($v[0], $v[1]))) 'list_min' $null (New-Object Drawing.Size(1, 1))
}
finally {
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
