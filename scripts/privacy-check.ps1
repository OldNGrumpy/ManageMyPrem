# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# privacy-check for Windows PowerShell 5.1 (N367); the same rules as scripts/privacy-check.sh, which the git
# pre-push hook runs (Git for Windows runs hooks with its own sh).
#
#   .\scripts\privacy-check.ps1                    the working tree
#   .\scripts\privacy-check.ps1 -Rev public        the tree of a revision
#   .\scripts\privacy-check.ps1 -Push public       every commit reachable from public that no remote-tracking ref has,
#                                                  with its message (what a push of public would send)
#   ... | .\scripts\privacy-check.ps1 -PrePush origin
#                                                  pre-push lines "LREF LSHA RREF RSHA" on the pipeline, as git gives
#                                                  them to the hook; the same rules as privacy-check.sh --pre-push
#
# Exit 0: no hits. Exit 1: hits. Exit 2: refused without a complete scan (no pattern file, the pattern file is tracked,
# a revision that doesn't resolve, or any git error while listing commits). It fails closed (N372).
param([string]$Rev, [string[]]$Push, [string]$PrePush)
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

function Refuse([string]$why) { Write-Host "privacy-check: $why; refusing"; Remove-Item $pf -ErrorAction SilentlyContinue; exit 2 }
$z = '0000000000000000000000000000000000000000'
$revs = New-Object System.Collections.Generic.List[string]

function Commit-Of([string]$o) {
  $c = git -C $root rev-parse -q --verify "$o^{commit}" 2>$null
  if ($LASTEXITCODE -ne 0 -or -not $c) { Refuse "$o is not a commit or a tag of a commit in this repository" }
  return ([string]$c).Trim()
}

function Add-Revs([string[]]$args2) {
  $out = git -C $root rev-list @args2 2>$null
  if ($LASTEXITCODE -ne 0) { Refuse ("git rev-list " + ($args2 -join ' ') + " failed") }
  foreach ($c in @($out)) { if ($c) { $revs.Add(([string]$c).Trim()) } }
}

function Scan-Tag([string]$o) {
  $t = git -C $root cat-file -t $o 2>$null
  if ($LASTEXITCODE -eq 0 -and $t -eq 'tag') {
    $body = git -C $root cat-file tag $o 2>$null
    if ($LASTEXITCODE -ne 0) { Refuse "can't read tag $o" }
    $mh = @($body | Select-String -Pattern $pats)
    if ($mh.Count -gt 0) { Write-Host "privacy-check: hits in tag ${o}:"; $mh | ForEach-Object { Write-Host $_.Line }; $script:hits = $true }
  }
}

function Scan-Revs {
  $all = @($revs | Sort-Object -Unique)
  foreach ($c in $all) {
    $msg = git -C $root log -1 --format=%B $c 2>$null
    if ($LASTEXITCODE -ne 0) { Refuse "can't read commit $c" }
    $mh = @($msg | Select-String -Pattern $pats)
    if ($mh.Count -gt 0) { Write-Host "privacy-check: hits in the message of commit ${c}:"; $mh | ForEach-Object { Write-Host $_.Line }; $script:hits = $true }
    Scan-Tree $c # every commit's tree: history is published too
  }
  Write-Host ("privacy-check: {0} commit(s) scanned" -f $all.Count)
}

try {
  if ($PrePush) {
    $names = @(git -C $root remote 2>$null)
    $exclude = if ($names -contains $PrePush) { "--remotes=$PrePush/*" } else { $null } # a URL: trust nothing
    foreach ($l in @($input)) {
      $f = ([string]$l).Trim() -split '\s+'
      if ($f.Count -lt 4) { continue }
      $lsha = $f[1]; $rsha = $f[3]
      if ($lsha -eq $z) { continue } # deleting a remote ref sends nothing
      $lc = Commit-Of $lsha
      Scan-Tag $lsha
      $rc = $null
      if ($rsha -ne $z) {
        $rc = git -C $root rev-parse -q --verify "$rsha^{commit}" 2>$null
        if ($LASTEXITCODE -ne 0) { $rc = $null } else { $rc = ([string]$rc).Trim() }
      }
      if ($rc) { git -C $root merge-base --is-ancestor $rc $lc 2>$null; if ($LASTEXITCODE -ne 0) { $rc = $null } }
      if ($rc) { Add-Revs @("$rc..$lc") }
      elseif ($exclude) { Add-Revs @($lc, '--not', $exclude) }
      else { Add-Revs @($lc) }
    }
    Scan-Revs
  } elseif ($Push) {
    foreach ($r in $Push) { $c = Commit-Of $r; Scan-Tag $r; Add-Revs @($c, '--not', '--remotes=*') }
    Scan-Revs
  } elseif ($Rev) { Scan-Tree $Rev } else { Scan-Tree '' }
} finally { Remove-Item $pf -ErrorAction SilentlyContinue }
if ($hits) { exit 1 }
Write-Host 'privacy-check: no hits'
exit 0
