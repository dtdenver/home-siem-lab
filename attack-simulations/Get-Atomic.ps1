# Get-Atomic — download a single Atomic Red Team technique's files.
#
# Why this exists: endpoint antivirus (Norton here) repeatedly blocked the full
# Install-AtomicRedTeam -getAtomics download, which pulls the entire atomics library.
# Fetching one technique at a time is small enough to get through, and you only need
# the technique you're about to test.
#
# Usage (run in an elevated PowerShell on the victim host):
#   Set-ExecutionPolicy Bypass -Scope Process -Force
#   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
#   . .\Get-Atomic.ps1          # dot-source to load the function
#   Get-Atomic T1082
#   Invoke-AtomicTest T1082 -ShowDetailsBrief
#
# NOTE: dot-source this file or paste it in PowerShell ISE. Pasting multi-line
# functions into the classic console can mangle them.

function Get-Atomic($id) {
  $dir = "C:\AtomicRedTeam\atomics\$id"
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  Invoke-WebRequest "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/$id/$id.yaml" -OutFile "$dir\$id.yaml" -UseBasicParsing
  foreach ($sub in 'src','bin') {
    try {
      $files = Invoke-RestMethod "https://api.github.com/repos/redcanaryco/atomic-red-team/contents/atomics/$id/$sub"
      New-Item -ItemType Directory -Path "$dir\$sub" -Force | Out-Null
      foreach ($f in $files | Where-Object type -eq 'file') {
        Invoke-WebRequest $f.download_url -OutFile "$dir\$sub\$($f.name)" -UseBasicParsing
      }
    } catch { }
  }
  Write-Host "Downloaded $id to $dir"
}
