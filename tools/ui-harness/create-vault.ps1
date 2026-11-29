# UI HARNESS (fake data only): screenshots the "Save logins on this drive" window (CreateVaultForm) and
# the "Write down your passphrase" window (PassphraseShownForm) for design checks. Never clicks Create
# or Copy, so it touches no drive, key or clipboard.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\create-vault.ps1 -OutDir <folder> [-Scale 1.5] [-Exe bin\test\PlugPass.exe] [-Prefix after]
# Run it in a fresh process each time so a rebuilt exe is loaded. Keep -OutDir outside the repo.
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [double]$Scale = 1.0,
    [string]$Exe = (Join-Path (Split-Path $PSScriptRoot -Parent | Split-Path -Parent) 'bin\test\PlugPass.exe'),
    [string]$Prefix = 'shot'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace Win -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[Win.Dpi]::SetProcessDPIAware() | Out-Null
New-Item -ItemType Directory -Force $OutDir | Out-Null
$asm = [Reflection.Assembly]::LoadFrom((Resolve-Path $Exe))
$flags = [Reflection.BindingFlags]'Instance,NonPublic,Public'
$suffix = if ($Scale -ne 1.0) { '_' + ([string]$Scale).Replace('.', '') + 'x' } else { '' }

$fakeRoot = 'X:\'
$fakePassphrase = 'acid-acorn-acre-adept-aft'

function Set-Field($obj, $name, $prop, $value) {
    $f = $obj.GetType().GetField($name, $flags)
    $f.GetValue($obj).$prop = $value
}

function Find-Control($root, $name) {
    $stack = New-Object System.Collections.Stack; $stack.Push($root)
    while ($stack.Count) {
        $c = $stack.Pop()
        if ($c.Name -eq $name) { return $c }
        foreach ($k in $c.Controls) { $stack.Push($k) }
    }
    $null
}

function Shoot($form, $name, [scriptblock]$after) {
    if ($Scale -ne 1.0) {   # simulate a bigger display scale: grow every font and control
        # Grow only fonts set on the control itself (the form, titles, the passphrase box); the rest
        # inherit them. Growing inherited fonts too would compound at every nesting level.
        $own = @()
        $stack = New-Object System.Collections.Stack; $stack.Push($form)
        while ($stack.Count) {
            $c = $stack.Pop()
            if ($c.Parent -eq $null -or -not $c.Font.Equals($c.Parent.Font)) { $own += , @($c, $c.Font) }
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        foreach ($pair in $own) {
            $f = $pair[1]
            $pair[0].Font = New-Object Drawing.Font($f.FontFamily, [float]($f.Size * $Scale), $f.Style)
        }
        $form.Scale((New-Object Drawing.SizeF([float]$Scale, [float]$Scale)))
    }
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(40, 40)
    $form.ShowInTaskbar = $false
    $form.Show()
    if ($after) { & $after $form }
    1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    # DrawToBitmap, not a screen copy: other windows on top (or a window larger than the screen)
    # don't spoil the picture.
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $form.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $b.Width, $b.Height)))
    $path = Join-Path $OutDir "${Prefix}_$name$suffix.png"; $bmp.Save($path); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path
}

$create = $asm.GetType('PlugPass.CreateVaultForm').GetConstructors($flags)[0]
$shown = $asm.GetType('PlugPass.PassphraseShownForm').GetConstructors($flags)[0]

Shoot ($create.Invoke(@($fakeRoot))) 'create_empty' $null
Shoot ($create.Invoke(@($fakeRoot))) 'create_shown' {
    param($f)
    Set-Field $f '_passphrase' 'Text' $fakePassphrase
    Set-Field $f '_again' 'Text' $fakePassphrase
    Set-Field $f '_show' 'Checked' $true
}
Shoot ($create.Invoke(@($fakeRoot))) 'create_error' {
    param($f)
    Set-Field $f '_pin' 'Text' '0000'
    Set-Field $f '_passphrase' 'Text' $fakePassphrase
    Set-Field $f '_again' 'Text' $fakePassphrase
    Set-Field $f '_message' 'Text' 'Wrong PIN. 7 tries left before the key is erased.'
}
Shoot ($shown.Invoke(@($fakePassphrase))) 'shown_normal' $null
Shoot ($shown.Invoke(@($fakePassphrase))) 'shown_copied' {
    param($f)
    $label = Find-Control $f 'copied'
    if ($label -eq $null) {   # older layout without the name: the empty label
        $stack = New-Object System.Collections.Stack; $stack.Push($f)
        while ($stack.Count) {
            $c = $stack.Pop()
            if ($c -is [Windows.Forms.Label] -and $c.Text -eq '') { $label = $c }
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
    }
    $label.Text = 'Copied. PlugPass clears the clipboard in 60 seconds.'
}
