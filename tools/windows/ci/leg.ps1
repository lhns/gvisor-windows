# Dot-source, then Set-Leg <native|rewrite|rewrite-fxsave>[-reserve]: the environment of one CI leg
# (ADR 0020: native %fs, forced rewrite mode, rewrite mode without XSAVE; -reserve: the stub is
# created with the guest range reserved, ADR 0035).
function Set-Leg([string]$Mode) {
  $env:WINSTUB_RESERVE_CREATE = if ($Mode -like '*-reserve') { '1' } else { '' }
  $Mode = $Mode -replace '-reserve$', ''
  $env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
  $env:WINSTUB_FPMODE = if ($Mode -eq 'rewrite-fxsave') { 'fxsave' } else { '' }
}
