#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
if (( EUID == 0 )); then echo 'No ejecutar como root o sudo.' >&2; exit 1; fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec /usr/bin/python3 -E -s -B "$here/remote.py" start "$@"
