# Dot-source, then Set-Leg <native|rewrite|rewrite-fxsave>[-noreserve][-appcontainer]: the environment of one CI leg
# (ADR 0020: native %fs, forced rewrite mode, rewrite mode without XSAVE; -noreserve: the stub is
# created by CreateProcess, guest range from 0x400000, WINSTUB_RESERVE_CREATE=0, ADR 0035; -appcontainer: AppContainer
# stubs, WINSTUB_SANDBOX=appcontainer, results 3z).
function Set-Leg([string]$Mode) {
  $env:WINSTUB_SANDBOX = if ($Mode -like '*-appcontainer') { 'appcontainer' } else { '' }
  $Mode = $Mode -replace '-appcontainer$', ''
  $env:WINSTUB_RESERVE_CREATE = if ($Mode -like '*-noreserve') { '0' } else { '' }
  $Mode = $Mode -replace '-noreserve$', ''
  $env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
  $env:WINSTUB_FPMODE = if ($Mode -eq 'rewrite-fxsave') { 'fxsave' } else { '' }
}

# Get-TestList: every Test and Fuzz function of the test binary, minus $env:EXCLUDE_TESTS (comma list).
function Get-TestList {
  $skip = @($env:EXCLUDE_TESTS -split ',' | Where-Object { $_ })
  # Quoted: PowerShell splits an unquoted -test.list into -test and .list for a native program.
  $l = @(& C:\ci\bin\winstub.test.exe '-test.list' '.' | ForEach-Object { "$_" } | Where-Object { $_ -match '^(Test|Fuzz)' -and $skip -notcontains $_ })
  if ($l.Count -eq 0) { throw 'winstub.test.exe -test.list listed no tests' }
  $l
}
