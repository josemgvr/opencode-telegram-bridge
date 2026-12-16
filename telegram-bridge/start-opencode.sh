#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
if (( EUID == 0 )); then echo 'No ejecutar como root o sudo.' >&2; exit 1; fi
if [[ $# -lt 1 || ! -d "$1" ]]; then echo 'Uso: bash start-opencode.sh /ruta/proyecto [--no-limits] [--no-telegram]' >&2; exit 2; fi
project=$(cd -- "$1" && pwd -P); shift
limits=1; telegram=1
for arg in "$@"; do case "$arg" in --no-limits) limits=0;; --no-telegram) telegram=0;; *) echo 'Opción desconocida.' >&2; exit 2;; esac; done
if ! command -v opencode >/dev/null; then echo 'OpenCode no está en PATH.' >&2; exit 1; fi
cd -- "$project"
/usr/bin/python3 -E -s -B telegram-bridge/configure-security.py --project "$project" --check
if (( limits )); then
  if ! command -v systemd-run >/dev/null || ! systemctl --user show-environment >/dev/null 2>&1; then echo 'No hay gestor systemd de usuario. No se inicia sin límites. Consulta el manual; --no-limits es una decisión local explícita.' >&2; exit 1; fi
fi
unset SDD_REMOTE_CHANNEL_KEY channel_key
if (( telegram )); then
  if [[ ! -t 0 ]]; then echo 'Se requiere una terminal interactiva.' >&2; exit 1; fi
  IFS= read -r -s -p 'Clave efímera del canal (64 hex): ' channel_key
  printf '\n'
  if [[ ! "$channel_key" =~ ^[0-9a-f]{64}$ ]]; then unset channel_key; echo 'Clave inválida.' >&2; exit 1; fi
  export SDD_REMOTE_CHANNEL_KEY="$channel_key"; unset channel_key
fi
if (( limits )); then
  exec systemd-run --user --scope --quiet -p MemoryHigh=6G -p MemoryMax=8G -p MemorySwapMax=1G -p CPUQuota=200% -p TasksMax=128 -- opencode --standalone
else
  echo 'Aviso: sin límites cgroup; los hooks no son una sandbox.' >&2
  exec opencode --standalone
fi
