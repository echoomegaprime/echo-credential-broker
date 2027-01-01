# ECHO Vault clip: the only part that touches the Windows clipboard.
# Started by vault-clip.mjs and spoken to over stdin/stdout, one line each way.
# Text goes out as base64 on this private pipe, never through a cmdlet, so
# PowerShell transcription and module logging have nothing to record.
#   next <ms>  wait for the NEXT copy        -> text <b64> | none
#   now        what is on the clipboard      -> text <b64> | none
#   clear      wipe, if it is still that copy -> ok | changed
#   put <b64>  give it back, if nothing newer was copied -> ok | changed
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -Namespace EchoVault -Name Clip -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();'

function Say([string]$line) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }
function Seq { [EchoVault.Clip]::GetClipboardSequenceNumber() }
function Try-Clip([scriptblock]$action) {
  # Another program can hold the clipboard open for a moment.
  for ($i = 0; $i -lt 10; $i++) {
    try { return & $action } catch { Start-Sleep -Milliseconds 60 }
  }
  throw 'clipboard_busy'
}
function Send-Text {
  $text = Try-Clip { [System.Windows.Forms.Clipboard]::GetText() }
  if ([string]::IsNullOrEmpty($text) -or $text.Length -gt 20000) { Say 'none'; return }
  Say ('text ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

$last = Seq
Say 'ready'
while ($null -ne ($line = [Console]::In.ReadLine())) {
  $word, $rest = $line.Split(' ', 2)
  try {
    switch ($word) {
      'next' {
        $until = [DateTime]::UtcNow.AddMilliseconds([double]$rest)
        while ((Seq) -eq $last -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 100 }
        if ((Seq) -eq $last) { Say 'none' } else { Start-Sleep -Milliseconds 80; $last = Seq; Send-Text }
      }
      'now' { $last = Seq; Send-Text }
      'clear' {
        if ((Seq) -ne $last) { Say 'changed' } else { Try-Clip { [System.Windows.Forms.Clipboard]::Clear() }; $last = Seq; Say 'ok' }
      }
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
          $last = Seq; Say 'ok'
        }
      }
      default { Say 'error' }
    }
  } catch { Say 'error' }
}
