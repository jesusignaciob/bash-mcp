#!/bin/bash
# ============================================================
# Sincroniza la config de cliente de bash-mcp (v1.0)
#
# Desde v1.0 el servidor escucha solo en loopback (127.0.0.1) y exige un
# bearer token, asi que la IP de WSL ya no forma parte de la URL: lo que
# hay que sincronizar es el token.
#
# Escribe en cada config encontrada:
#   url     -> http://127.0.0.1:54321/mcp/
#   headers -> Authorization: Bearer <token>
#
# El token se genera la primera vez y se guarda en
# ~/.local/share/bash-mcp/auth_token (0600). BASH_MCP_AUTH_TOKEN, si esta
# definida, tiene prioridad.
# ============================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENDPOINT="http://127.0.0.1:54321/mcp/"

TOKEN="$("$REPO_ROOT"/.venv/bin/python - <<'PY'
import sys
sys.path.insert(0, "src")
from bash_mcp import auth
print(auth.ensure_token())
PY
)"
echo "Token listo (${#TOKEN} caracteres)."

sync_config() {
    local cfg="$1"
    [ -f "$cfg" ] || return 0
    CFG="$cfg" ENDPOINT="$ENDPOINT" TOKEN="$TOKEN" python3 - <<'PY'
import json, os

path = os.environ["CFG"]
try:
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
except Exception as exc:
    print(f"  ! {path}: no se pudo leer ({exc})")
    raise SystemExit(0)

servers = cfg.get("mcpServers") or {}
entry = servers.get("bash-mcp")
if entry is None:
    print(f"  - {path}: sin entry bash-mcp, nada que hacer")
    raise SystemExit(0)

entry["url"] = os.environ["ENDPOINT"]
headers = dict(entry.get("headers") or {})
headers["Authorization"] = "Bearer " + os.environ["TOKEN"]
entry["headers"] = headers

with open(path, "w", encoding="utf-8", newline="\n") as f:
    f.write(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
print(f"  + {path}: url + cabecera Authorization actualizados")
PY
}

sync_config "/mnt/c/Users/jesus/.minimax/mcp/mcp.json"
sync_config "/mnt/c/Users/jesus/.cursor/mcp.json"

echo "Listo. bash-mcp accesible en: $ENDPOINT"
