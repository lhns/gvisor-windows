# Dot-source, then Set-Leg <native|rewrite|rewrite-fxsave>: the environment of one CI leg
# (ADR 0020: native %fs, forced rewrite mode, rewrite mode without XSAVE).
function Set-Leg([string]$Mode) {
  $env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
  $env:WINSTUB_FPMODE = if ($Mode -eq 'rewrite-fxsave') { 'fxsave' } else { '' }
}
