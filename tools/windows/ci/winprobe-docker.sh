#!/bin/bash
# A `docker` for test/android-probe/{inside,stream}.sh on a Windows runner: the two
# calls they make, answered by runsc.exe. Needs WINPROBE_RUNSC and WINPROBE_ROOT
# (the --root of the container). Installed as "docker" by android-probe.ps1.
#   docker exec [-e K=V]... CONTAINER CMD...  ->  runsc exec -env K=V CONTAINER CMD...
#   docker inspect -f '{{.State.Running}}' C  ->  true or false from `runsc state`
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cmd=$1; shift
case $cmd in
exec)
  envs=()
  while [ "$1" = -e ]; do envs+=(-env "$2"); shift 2; done
  exec "$WINPROBE_RUNSC" "--root=$WINPROBE_ROOT" exec "${envs[@]}" "$@" </dev/null ;;
inspect)
  c=${@: -1}
  case $("$WINPROBE_RUNSC" "--root=$WINPROBE_ROOT" state "$c" 2>/dev/null) in
  *'"status": "running"'*|*'"status": "created"'*) echo true ;;
  *) echo false ;;
  esac ;;
*) echo "winprobe-docker: unsupported: $cmd $*" >&2; exit 2 ;;
esac
