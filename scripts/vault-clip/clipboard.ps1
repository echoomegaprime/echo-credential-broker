# ECHO Vault clip: the only part that touches the Windows clipboard.
# Started by vault-clip.mjs and spoken to over stdin/stdout: one line in, one line out.
# Text goes out as base64 on this private pipe, never through a cmdlet, so
# PowerShell transcription and module logging have nothing to record.
#   next <ms>  wait for the NEXT copy         -> text <b64> | none
#   now        what is on the clipboard       -> text <b64> | none
#   clear      wipe, if it is still that copy -> ok | changed
#   put <b64>  give it back, if nothing newer was copied -> ok | changed
#   hold       the copy on the clipboard is ours to wipe -> ok | changed
#   exit       stop and leave the clipboard as it is
# When its input ends without "exit", a key that is ours is wiped. Windows ends this process together
# with a program that is killed by force, so that case is not covered.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -Namespace EchoVault -Name Clip -MemberDefinition @'
[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
[DllImport("user32.dll")] static extern bool OpenClipboard(System.IntPtr owner);
[DllImport("user32.dll")] static extern bool EmptyClipboard();
[DllImport("user32.dll")] static extern bool CloseClipboard();
// Checked and wiped while this process holds the clipboard, so a newer copy cannot slip in between.
// 1 wiped, 0 something newer is there, -1 busy
public static int WipeIf(uint expected) {
  if (!OpenClipboard(System.IntPtr.Zero)) return -1;
  try { return GetClipboardSequenceNumber() != expected ? 0 : EmptyClipboard() ? 1 : -1; }
  finally { CloseClipboard(); }
}
'@

function Say([string]$line) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }
function Seq { [EchoVault.Clip]::GetClipboardSequenceNumber() }
function Try-Clip([scriptblock]$action) {
  # Another program can hold the clipboard open for a moment.
  for ($i = 0; $i -lt 10; $i++) {
    try { return & $action } catch { Start-Sleep -Milliseconds 60 }
  }
  throw 'clipboard_busy'
}
function Wipe {
  for ($i = 0; $i -lt 10; $i++) {
    $r = [EchoVault.Clip]::WipeIf($script:last)
    if ($r -ge 0) { break }
    Start-Sleep -Milliseconds 60
  }
  if ($r -lt 0) { throw 'clipboard_busy' }
  $script:mine = $false
  if ($r -eq 1) { $script:last = Seq }
  return $r -eq 1
}
function Send-Text {
  # Read until nothing changed during the read, so the text and the sequence number belong together.
  for ($i = 0; $i -lt 10; $i++) {
    $before = Seq
    $text = Try-Clip { [System.Windows.Forms.Clipboard]::GetText() }
    if ((Seq) -eq $before) { break }
  }
  $script:last = $before
  $script:mine = $false
  if ([string]::IsNullOrEmpty($text) -or $text.Length -gt 20000) { Say 'none'; return }
  Say ('text ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

$last = Seq
$mine = $false
$left = $false
Say 'ready'
while (-not $left -and $null -ne ($line = [Console]::In.ReadLine())) {
  $word, $rest = $line.Split(' ', 2)
  try {
    switch ($word) {
      'next' {
        $until = [DateTime]::UtcNow.AddMilliseconds([double]$rest)
        while ((Seq) -eq $last -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 100 }
        if ((Seq) -eq $last) { Say 'none' } else { Start-Sleep -Milliseconds 80; Send-Text }
      }
      'now' { Send-Text }
      'clear' { if (Wipe) { Say 'ok' } else { Say 'changed' } }
      'hold' { if ((Seq) -eq $last) { $mine = $true; Say 'ok' } else { Say 'changed' } }
      'put' {
        if ((Seq) -ne $last) { Say 'changed' } else {
          $data = New-Object System.Windows.Forms.DataObject
          $data.SetData([System.Windows.Forms.DataFormats]::UnicodeText, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($rest)))
          # Keep it out of Windows clipboard history and cloud sync.
          $zero = New-Object IO.MemoryStream(, [byte[]](0, 0, 0, 0))
          $data.SetData('ExcludeClipboardContentFromMonitorProcessing', $zero)
          $data.SetData('CanIncludeInClipboardHistory', $zero)
          $data.SetData('CanUploadToCloudClipboard', $zero)
          Try-Clip { [System.Windows.Forms.Clipboard]::SetDataObject($data, $true) }
          $last = Seq; $mine = $true; Say 'ok'
        }
      }
      'exit' { $left = $true }
      default { Say 'error' }
    }
  } catch { Say 'error' }
}
if (-not $left -and $mine) { try { [void](Wipe) } catch { } }
