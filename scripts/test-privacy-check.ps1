# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Tests for scripts\privacy-check.ps1 (N372), for Windows PowerShell 5.1: every way of listing what a push sends must
# either scan it or refuse (exit 2), never pass without scanning. Runs in a throwaway repository with its own pattern
# file; needs only git.
#
#   powershell.exe -NoProfile -File scripts\test-privacy-check.ps1
$ErrorActionPreference = 'Continue' # native git writes to stderr; exit codes decide
$src = Join-Path $PSScriptRoot 'privacy-check.ps1'
$w = Join-Path ([IO.Path]::GetTempPath()) ('mmp-pc-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $w | Out-Null
$fails = 0
$saved = @{}
foreach ($v in 'MMP_PRIVACY_PATTERNS', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL') {
  $saved[$v] = [Environment]::GetEnvironmentVariable($v)
}
try {
  $env:GIT_CONFIG_NOSYSTEM = '1'
  $env:GIT_CONFIG_GLOBAL = Join-Path $w 'gitconfig'
  [IO.File]::WriteAllText($env:GIT_CONFIG_GLOBAL, "[init]`n`tdefaultBranch = main`n[advice]`n`tdetachedHead = false`n[core]`n`tautocrlf = false`n")
  $env:GIT_AUTHOR_NAME = 'test'; $env:GIT_AUTHOR_EMAIL = 'test@example.test'
  $env:GIT_COMMITTER_NAME = 'test'; $env:GIT_COMMITTER_EMAIL = 'test@example.test'
  [IO.File]::WriteAllText((Join-Path $w 'patterns.txt'), "# test patterns`nSECRETHOST`nallow ALLOWED.md SECRETHOST`n")
  $env:MMP_PRIVACY_PATTERNS = Join-Path $w 'patterns.txt'

  $r = Join-Path $w 'repo'
  git init -q $r 2>&1 | Out-Null
  git init -q --bare (Join-Path $w 'remote.git') 2>&1 | Out-Null
  Push-Location $r
  git remote add origin (Join-Path $w 'remote.git')
  function Commit-File([string]$file, [string]$text, [string]$msg) {
    [IO.File]::WriteAllText((Join-Path $r $file), "$text`n")
    git add $file 2>&1 | Out-Null; git commit -q -m $msg 2>&1 | Out-Null
    return ([string](git rev-parse HEAD)).Trim()
  }
  $c1 = Commit-File 'a.txt' 'clean' 'first'
  $c2 = Commit-File 'b.txt' 'SECRETHOST in a file' 'second'
  $c3 = Commit-File 'b.txt' 'gone' 'third'
  $c4 = Commit-File 'ALLOWED.md' 'SECRETHOST is allowed here' 'fourth'
  git checkout -q -b side $c1 2>&1 | Out-Null
  $s1 = Commit-File 's.txt' 'side' 'side commit'
  git checkout -q main 2>&1 | Out-Null
  $z = '0000000000000000000000000000000000000000'
  $unknown = '1111111111111111111111111111111111111111'

  # each case runs the script in a separate Windows PowerShell, as the hook or a person would
  function Expect([int]$want, [string]$name, [string[]]$scriptArgs, [string]$stdin) {
    $cmd = Join-Path $w 'case.cmd'
    $argText = ($scriptArgs | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $in = Join-Path $w 'stdin.txt'
    [IO.File]::WriteAllText($in, $stdin)
    $body = "@powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$src`" $argText < `"$in`" > `"$w\out.txt`" 2>&1`r`n@exit /b %ERRORLEVEL%`r`n"
    [IO.File]::WriteAllText($cmd, $body)
    cmd.exe /c $cmd
    $got = $LASTEXITCODE
    if ($got -eq $want) { Write-Host "ok   $name" } else {
      Write-Host "FAIL ${name}: exit $got, want $want"
      Get-Content (Join-Path $w 'out.txt') | ForEach-Object { Write-Host "     $_" }
      $script:fails++
    }
  }
  function L([string]$lref, [string]$lsha, [string]$rref, [string]$rsha) { "$lref $lsha $rref $rsha`n" }

  Expect 1 'new branch scans the whole history' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $z)
  Expect 0 'new clean branch' @('-PrePush', 'origin') (L refs/heads/side $s1 refs/heads/side $z)
  Expect 1 'unknown remote sha scans everything' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $unknown)
  Expect 0 'fast-forward scans only the range' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $c3)
  Expect 1 'fast-forward range with a hit' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $c1)
  Expect 1 'forced push scans everything' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $s1)
  git update-ref refs/remotes/origin/main $c3
  Expect 0 'unknown remote sha, history already on origin' @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $unknown)
  git update-ref refs/remotes/backup/main $c3
  git update-ref -d refs/remotes/origin/main
  Expect 1 "another remote's tracking refs don't count" @('-PrePush', 'origin') (L refs/heads/main $c4 refs/heads/main $unknown)
  Expect 1 'a URL remote trusts no tracking ref' @('-PrePush', 'https://example.test/repo.git') (L refs/heads/main $c4 refs/heads/main $unknown)
  git update-ref -d refs/remotes/backup/main
  git tag light $c1
  git tag -a -m 'release with SECRETHOST in the message' annotated $c1
  git tag -a -m 'clean release' cleantag $c1
  Expect 0 'lightweight tag' @('-PrePush', 'origin') (L refs/tags/light $c1 refs/tags/light $z)
  $at = ([string](git rev-parse annotated)).Trim()
  Expect 1 'annotated tag message is scanned' @('-PrePush', 'origin') (L refs/tags/annotated $at refs/tags/annotated $z)
  $ct = ([string](git rev-parse cleantag)).Trim()
  Expect 0 'clean annotated tag' @('-PrePush', 'origin') (L refs/tags/cleantag $ct refs/tags/cleantag $z)
  Expect 0 'deletion' @('-PrePush', 'origin') (L '(delete)' $z refs/heads/old $c4)
  Expect 2 'unknown local sha refuses' @('-PrePush', 'origin') (L refs/heads/main '2222222222222222222222222222222222222222' refs/heads/main $z)
  $tree = ([string](git rev-parse 'HEAD^{tree}')).Trim()
  Expect 2 'a tree instead of a commit refuses' @('-PrePush', 'origin') (L refs/heads/main $tree refs/heads/main $z)
  Expect 2 '-Push with a range refuses' @('-Push', "$c1..$c4") ''
  Expect 2 '-Push with an unknown revision refuses' @('-Push', 'nosuchbranch') ''
  Expect 1 '-Push scans history' @('-Push', 'main') ''
  Expect 0 '-Push of a clean branch' @('-Push', 'side') ''
  Expect 0 '-Rev of a clean tree' @('-Rev', $c4) ''
  Expect 1 '-Rev of a tree with a hit' @('-Rev', $c2) ''
  $env:MMP_PRIVACY_PATTERNS = Join-Path $w 'missing.txt'
  Expect 2 'missing pattern file refuses' @('-Push', 'side') ''
  $env:MMP_PRIVACY_PATTERNS = Join-Path $w 'patterns.txt'
  Pop-Location
} finally {
  foreach ($v in $saved.Keys) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
  Set-Location $PSScriptRoot
  Remove-Item -Recurse -Force $w -ErrorAction SilentlyContinue
}
if ($fails -eq 0) { Write-Host 'all privacy-check tests passed'; exit 0 }
Write-Host "$fails privacy-check test(s) failed"
exit 1
