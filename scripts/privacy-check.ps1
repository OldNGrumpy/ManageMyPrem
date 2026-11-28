# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# privacy-check for Windows PowerShell 5.1 (N367); the same rules as scripts/privacy-check.sh, which the git
# pre-push hook runs (Git for Windows runs hooks with its own sh).
#
#   .\scripts\privacy-check.ps1                  the working tree
#   .\scripts\privacy-check.ps1 -Rev public      the tree of a revision
#   .\scripts\privacy-check.ps1 -Push public     every commit reachable from public that no remote has, and its message
param([string]$Rev, [string]$Push)
$ErrorActionPreference = 'Continue' # native git writes to stderr; exit codes decide
$root = (git rev-parse --show-toplevel).Trim()
$pat = if ($env:MMP_PRIVACY_PATTERNS) { $env:MMP_PRIVACY_PATTERNS } else { Join-Path $root 'bin\lab\privacy-patterns.txt' }
if (-not (Test-Path $pat)) { Write-Host "privacy-check: no pattern file at $pat (set MMP_PRIVACY_PATTERNS); refusing"; exit 2 }
$rel = $null
if ($pat.StartsWith($root.Replace('/', '\'), [StringComparison]::OrdinalIgnoreCase) -or $pat.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
  $rel = $pat.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
  git -C $root ls-files --error-unmatch -- $rel 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) { Write-Host "privacy-check: the pattern file $rel is tracked by git; it must stay out of the repository"; exit 2 }
}
$lines = Get-Content $pat | ForEach-Object { $_.TrimEnd("`r") }
$pats = @($lines | Where-Object { $_ -and -not $_.StartsWith('#') -and -not $_.StartsWith('allow ') })
$allow = @($lines | Where-Object { $_.StartsWith('allow ') } | ForEach-Object {
  $r = $_.Substring(6); $i = $r.IndexOf(' '); [pscustomobject]@{ Path = $r.Substring(0, $i); Re = $r.Substring($i + 1) } })
if ($pats.Count -eq 0) { Write-Host "privacy-check: $pat has no patterns; refusing"; exit 2 }
$pf = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllText($pf, (($pats -join "`n") + "`n"))
$hits = $false

function Filter-Hits([string[]]$out, [string]$prefix) {
  foreach ($l in $out) {
    if ($prefix -and $l.StartsWith("${prefix}:")) { $l = $l.Substring($prefix.Length + 1) }
    $m = [regex]::Match($l, '^([^:]*):([0-9]+):(.*)$')
    if (-not $m.Success) { continue }
    $ok = $false
    foreach ($a in $allow) { if ($m.Groups[1].Value -eq $a.Path -and $m.Groups[3].Value -match $a.Re) { $ok = $true } }
    if (-not $ok) { $l }
  }
}

function Scan-Tree([string]$r) {
  Push-Location $root
  try {
    if ($r) { $out = git grep -I -n -E -f $pf $r -- . 2>$null } else { $out = git grep -I -n -E --untracked -f $pf -- . ':!bin/' 2>$null }
  } finally { Pop-Location }
  $f = @(Filter-Hits @($out) $r)
  if ($f.Count -gt 0) {
    $where = if ($r) { $r } else { 'the working tree' }
    Write-Host "privacy-check: hits in ${where}:"
    $f | ForEach-Object { Write-Host $_ }
    $script:hits = $true
  }
}

try {
  if ($Push) {
    foreach ($c in (git -C $root rev-list $Push --not --remotes)) {
      $msg = git -C $root log -1 --format=%B $c
      $mh = @($msg | Select-String -Pattern $pats)
      if ($mh.Count -gt 0) { Write-Host "privacy-check: hits in the message of commit ${c}:"; $mh | ForEach-Object { Write-Host $_.Line }; $hits = $true }
      Scan-Tree $c
    }
  } elseif ($Rev) { Scan-Tree $Rev } else { Scan-Tree '' }
} finally { Remove-Item $pf -ErrorAction SilentlyContinue }
if ($hits) { exit 1 }
Write-Host 'privacy-check: no hits'
exit 0
