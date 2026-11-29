# Screenshot harness for the vault passphrase window (PassphraseForm) and the "Saved logins" variant
# of the PIN window (PinForm with no site). Fake data only: it shows the windows, never opens a vault,
# never touches a drive, and nothing is typed. Run it in a fresh process so a rebuilt exe is loaded:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\ui-harness\passphrase-window.ps1 `
#       -Exe bin\test\PlugPass.exe -OutDir $env:TEMP\pp-shots -Scale 1.5 -Prefix after
# -Scale grows every font and control to simulate a bigger display scale (1.0, 1.5, 2.0).
# Screenshots go to -OutDir as <Prefix>_<state>_<scale>.png; keep them out of the repo.
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [double]$Scale = 1.0,
    [string]$Prefix = 'shot'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace Win -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[Win.Dpi]::SetProcessDPIAware() | Out-Null
New-Item -ItemType Directory -Force $OutDir | Out-Null
$asm = [Reflection.Assembly]::LoadFrom((Resolve-Path $Exe))
$flags = [Reflection.BindingFlags]'Instance,NonPublic,Public'

function Shoot($form, $name) {
    if ($Scale -ne 1.0) {
        # Read every control's font first: children inherit the parent's font, so changing the parent
        # first would scale them twice.
        $all = New-Object System.Collections.ArrayList
        $stack = New-Object System.Collections.Stack; $stack.Push($form)
        while ($stack.Count) {
            $c = $stack.Pop(); [void]$all.Add(@($c, $c.Font))
            foreach ($k in $c.Controls) { $stack.Push($k) }
        }
        foreach ($pair in $all) {
            $f = $pair[1]
            $pair[0].Font = New-Object Drawing.Font($f.FontFamily, [float]($f.Size * $Scale), $f.Style)
        }
        $form.Scale((New-Object Drawing.SizeF([float]$Scale, [float]$Scale)))
    }
    $form.TopMost = $true
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(40, 40)
    $form.Show(); 1..20 | ForEach-Object { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 }
    $b = $form.Bounds; $bmp = New-Object Drawing.Bitmap($b.Width, $b.Height)
    $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
    $path = Join-Path $OutDir ('{0}_{1}_{2}.png' -f $Prefix, $name, $Scale)
    $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
    $form.Close(); $form.Dispose(); $path
}

function New-Question($typeName, [hashtable]$fields) {
    $t = $asm.GetType($typeName)
    $q = [Activator]::CreateInstance($t, $true)
    foreach ($k in $fields.Keys) { $t.GetField($k, $flags).SetValue($q, $fields[$k]) }
    $q
}

function New-Window($formName, $q) {
    $asm.GetType($formName).GetConstructors($flags)[0].Invoke(@($q))
}

$long = 'sign-in.accounts.very-long-example-subdomain.example-company.co.uk'   # 60+ characters
$wrong = "That passphrase doesn't open the saved logins on this drive."
$pp = 'PlugPass.PassphraseQuestion'
Shoot (New-Window 'PlugPass.PassphraseForm' (New-Question $pp @{ Host = 'github.com'; Drive = 'F:\' })) 'normal'
Shoot (New-Window 'PlugPass.PassphraseForm' (New-Question $pp @{ Host = $null; Drive = 'F:\' })) 'nohost'
Shoot (New-Window 'PlugPass.PassphraseForm' (New-Question $pp @{ Host = 'github.com'; Drive = 'F:\'; Error = $wrong })) 'error'
Shoot (New-Window 'PlugPass.PassphraseForm' (New-Question $pp @{ Host = 'github.com'; Drive = 'F:\'; Error = $wrong; WaitSeconds = 4 })) 'wait'
Shoot (New-Window 'PlugPass.PassphraseForm' (New-Question $pp @{ Host = $long; Drive = 'F:\' })) 'longhost'

$pin = 'PlugPass.PinQuestion'
Shoot (New-Window 'PlugPass.PinForm' (New-Question $pin @{ RpId = $null; TriesLeft = 8 })) 'pin_savedlogins'
Shoot (New-Window 'PlugPass.PinForm' (New-Question $pin @{ RpId = $null; TriesLeft = 2; Error = 'Wrong PIN. 2 tries left.' })) 'pin_savedlogins_error'
Shoot (New-Window 'PlugPass.PinForm' (New-Question $pin @{ RpId = 'github.com'; TriesLeft = 8 })) 'pin_site'
