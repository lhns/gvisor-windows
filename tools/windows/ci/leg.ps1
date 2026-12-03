# Dot-source, then Set-Leg <native|rewrite|rewrite-fxsave>[-noreserve]: the environment of one CI leg
# (ADR 0020: native %fs, forced rewrite mode, rewrite mode without XSAVE; -noreserve: the stub is
# created by CreateProcess, guest range from 0x400000, WINSTUB_RESERVE_CREATE=0, ADR 0035).
function Set-Leg([string]$Mode) {
  $env:WINSTUB_RESERVE_CREATE = if ($Mode -like '*-noreserve') { '0' } else { '' }
  $Mode = $Mode -replace '-noreserve$', ''
  $env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
  $env:WINSTUB_FPMODE = if ($Mode -eq 'rewrite-fxsave') { 'fxsave' } else { '' }
}
