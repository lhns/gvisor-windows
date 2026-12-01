# Dot-sourced by the podman scripts here: what they share. Set-Leg <native|rewrite|rewrite-fxsave> (the platform
# environment of a mode, ../ci/leg.ps1), and the podman client and engine URL of a run.
. "$PSScriptRoot\..\ci\leg.ps1"

# The podman.exe of the unpacked client under $Root\tools.
function Find-Podman([string]$Root) { (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName }

# The podman client's unix: URL for a socket on the current drive (a drive letter does not survive url parsing).
function Unix-Url([string]$Path) { 'unix://' + ($Path -replace '^[A-Za-z]:', '' -replace '\\', '/') }

# The URL of the engine that start-engine.ps1 started with -Work $Work (it writes the socket's path to sock.path).
function Engine-Url([string]$Work) { Unix-Url (Get-Content "$Work\sock.path") }
