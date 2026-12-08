# Dot-source, then Set-Leg <native|rewrite|rewrite-fxsave>[-noreserve][-lockdown|-appcontainer]: the environment of one CI leg
# (ADR 0020: native %fs, forced rewrite mode, rewrite mode without XSAVE; -noreserve: the stub is
# created by CreateProcess, guest range from 0x400000, WINSTUB_RESERVE_CREATE=0, ADR 0035; -lockdown:
# lockdown-token stubs, WINSTUB_SANDBOX=lockdown, the fallback of ADR 0054; -appcontainer: AppContainer
# stubs, WINSTUB_SANDBOX=appcontainer, the default since ADR 0054). -noreserve cannot run AppContainer stubs
# (ADR 0050), so it implies -lockdown unless a sandbox suffix is given.
function Set-Leg([string]$Mode) {
  $sandbox = ''
  if ($Mode -like '*-appcontainer') { $sandbox = 'appcontainer'; $Mode = $Mode -replace '-appcontainer$', '' }
  elseif ($Mode -like '*-lockdown') { $sandbox = 'lockdown'; $Mode = $Mode -replace '-lockdown$', '' }
  $env:WINSTUB_RESERVE_CREATE = if ($Mode -like '*-noreserve') { '0' } else { '' }
  if ($env:WINSTUB_RESERVE_CREATE -and -not $sandbox) { $sandbox = 'lockdown' }
  $env:WINSTUB_SANDBOX = $sandbox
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
