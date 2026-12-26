#!/bin/sh
# gofmt over the files the Windows port owns; upstream-owned files are not reformatted.
# Needs an LF checkout (the ci.yml gofmt job runs on ubuntu).
set -eu
cd "$(dirname "$0")/../../.."
dirs="pkg/sentry/platform/winstub pkg/sentry/fsimpl/cgroup2fs pkg/sentry/devices/loop pkg/sentry/fsimpl/ext pkg/sentry/psi pkg/sentry/fsimpl/gofer/winhost pkg/tcpip/winnat runsc/winrunsc tools/windows"
# Single files the port added to upstream packages.
singles="pkg/sentry/kernel/profstats.go runsc/boot/network_winnat.go"
files=$(git ls-files '*_windows.go' '*_windows_test.go' | grep -v '^third_party/' || true)
bad=$(gofmt -l $dirs $singles $files | sort -u)
if [ -n "$bad" ]; then
  echo "not gofmt-clean:"
  echo "$bad"
  exit 1
fi
