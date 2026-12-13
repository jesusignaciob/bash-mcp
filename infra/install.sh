#!/bin/bash
# ============================================================
# bash-mcp installer — idempotent.
# Run from the repo root: ./infra/install.sh [--dry-run]
#
# Deploys:
#   - systemd unit       → ~/.config/systemd/user/bash-mcp.service
#   - PreToolUse hook     → /mnt/c/Users/jesus/.minimax/agents/mavis/hooks/bash-mcp-redirect.md
#   - Skill               → /mnt/c/Users/jesus/.minimax/skills/bash-mcp/{SKILL.md,_meta.json}
#                         (and the legacy /mnt/c/Users/jesus/.mavis/skills/bash-mcp/)
#   - mcp.json entry      → /mnt/c/Users/jesus/.minimax/mcp/mcp.json (idempotent overwrite of bash-mcp,
#                          with the loopback URL and the bearer token)
#   - Agent prompt rule   → mavis agent "mavis" (manual apply, see step [5/5])
#
# Flags:
#   --dry-run    Print what would happen without making any changes.
#
# The mavis mcp create command is always printed (manual step from PowerShell).
# ============================================================
set -e

DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            echo "Usage: $0 [--dry-run]"
            echo ""
            echo "Deploys bash-mcp to ~/.config/systemd/user/, /mnt/c/Users/jesus/.minimax/, /mnt/c/Users/jesus/.mavis/"
            echo "with --dry-run: print what would happen without making changes"
            exit 0
            ;;
        *) echo "Unknown argument: $arg" >&2; exit 2 ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INFRA="$REPO_ROOT/infra"
WSL_USER_HOME="/mnt/c/Users/jesus"

# Helper: run a command OR print it under --dry-run.
# Usage: run_or_print "step description" command [args...]
run_or_print() {
    local label="$1"; shift
    if [ "$DRY_RUN" = "1" ]; then
        printf '  [DRY-RUN] %s: ' "$label"
        printf '%q ' "$@"
        echo
    else
        "$@"
    fi
}

echo "=== bash-mcp install ==="
echo "Repo root: $REPO_ROOT"
echo "WSL home:  $WSL_USER_HOME"
[ "$DRY_RUN" = "1" ] && echo "MODE:      DRY-RUN (no changes will be made)"
echo ""

# 1. systemd unit (reference) + start the server
echo "[1/5] systemd unit + server start"
run_or_print "mkdir"  mkdir -p ~/.config/systemd/user
run_or_print "cp"     cp -f "$INFRA/systemd/bash-mcp.service" ~/.config/systemd/user/

# systemd may be disabled (/etc/wsl.conf -> systemd=false). On such an
# instance `systemctl --user` is a SILENT no-op ("Failed to connect to bus"),
# so detect it and fall back to the screen-based launcher, which is the
# supported path there.
if systemctl --user show-environment >/dev/null 2>&1; then
    run_or_print "systemd" systemctl --user daemon-reload
    run_or_print "systemd" systemctl --user enable bash-mcp.service
    run_or_print "systemd" systemctl --user restart bash-mcp.service
    echo "  -> systemd available: unit enabled + restarted"
else
    echo "  -> systemd NOT available (systemd=false?): starting via the screen launcher"
    run_or_print "launcher" bash "$INFRA/launcher.sh"
fi

# 2. PreToolUse hook
echo ""
echo "[2/5] PreToolUse hook"
HOOK_DST="$WSL_USER_HOME/.minimax/agents/mavis/hooks"
run_or_print "mkdir"  mkdir -p "$HOOK_DST"
run_or_print "cp"     cp -f "$INFRA/hooks/bash-mcp-redirect.md" "$HOOK_DST/"
run_or_print "cp"     cp -f "$INFRA/hooks/bash-mcp-redirect.js" "$HOOK_DST/"
[ "$DRY_RUN" = "1" ] && echo "  -> [DRY-RUN] would copy to $HOOK_DST/" \
                       || echo "  -> copied to $HOOK_DST/"

# 3. Skill
echo ""
echo "[3/5] Skill"
SKILL_DST="$WSL_USER_HOME/.minimax/skills/bash-mcp"
LEGACY_SKILL_DST="$WSL_USER_HOME/.mavis/skills/bash-mcp"
run_or_print "mkdir"  mkdir -p "$SKILL_DST"
run_or_print "cp"     cp -f "$INFRA/skills/bash-mcp/SKILL.md" "$SKILL_DST/"
run_or_print "cp"     cp -f "$INFRA/skills/bash-mcp/_meta.json" "$SKILL_DST/"
# Legacy runtime path — older MiniMax Code installs read ~/.mavis/skills/.
run_or_print "mkdir"  mkdir -p "$LEGACY_SKILL_DST"
run_or_print "cp"     cp -f "$INFRA/skills/bash-mcp/SKILL.md" "$LEGACY_SKILL_DST/"
run_or_print "cp"     cp -f "$INFRA/skills/bash-mcp/_meta.json" "$LEGACY_SKILL_DST/"
[ "$DRY_RUN" = "1" ] && echo "  -> [DRY-RUN] would copy to $SKILL_DST/ and $LEGACY_SKILL_DST/" \
                       || echo "  -> copied to $SKILL_DST/ and $LEGACY_SKILL_DST/"

# 4. mcp.json entry (idempotent overwrite of bash-mcp only)
echo ""
echo "[4/5] mcp.json entry"
MCP_JSON="$WSL_USER_HOME/.minimax/mcp/mcp.json"
ENDPOINT="http://127.0.0.1:54321/mcp/"
if [ "$DRY_RUN" = "1" ]; then
    echo "  [DRY-RUN] would edit: $MCP_JSON"
    echo "  [DRY-RUN] would set: bash-mcp.url = $ENDPOINT"
    echo "  [DRY-RUN] would set: the Authorization header from the bearer token"
else
    # The bearer token (v1.0): generated on the first run and stored 0600 in
    # the data directory. BASH_MCP_AUTH_TOKEN wins when it is set.
    BASH_MCP_TOKEN=$(cd "$REPO_ROOT" && .venv/bin/python -c '
import sys
sys.path.insert(0, "src")
from bash_mcp import auth
print(auth.ensure_token())
')
    # Pass values via env vars (heredoc-to-stdin does not expand bash variables
    # when piped to `python3 -`, so we cannot rely on heredoc substitution here).
    BASH_MCP_MCP_JSON="$MCP_JSON" BASH_MCP_ENDPOINT="$ENDPOINT" \
    BASH_MCP_TOKEN="$BASH_MCP_TOKEN" python3 -c '
import json, os
from pathlib import Path
mcp_path = Path(os.environ["BASH_MCP_MCP_JSON"])
endpoint = os.environ["BASH_MCP_ENDPOINT"]
token = os.environ["BASH_MCP_TOKEN"]
if not mcp_path.exists():
    print(f"  ! {mcp_path} does not exist — skipping (create it manually first)")
else:
    cfg = json.loads(mcp_path.read_text(encoding="utf-8"))
    desc = (
        "WSL bash executor \u2014 REQUIRED for any WSL command. "
        "Tools (v0.11.0, 17): bash_run_command, bash_check_env, bash_list_binaries, "
        "bash_which, bash_mcp_status, bash_mcp_classify, bash_mcp_audit_read, "
        "bash_mcp_session_create, bash_mcp_session_run, bash_mcp_session_destroy, "
        "bash_mcp_session_list, bash_mcp_session_fork, bash_mcp_env_share, "
        "bash_mcp_env_list, bash_mcp_env_delete, bash_mcp_session_bind_env. "
        "DO NOT use `wsl -d ... -- bash -c \"...\"` from PowerShell \u2014 that path has "
        "quoting, UTF-16, and PATH bugs. Instead, call bash_run_command({command: \"...\"}). "
        "Safety: denylist (HARD + SOFT) + timeouts + output cap + audit log; "
        "pass dangerous=true to bypass the SOFT denylist (HARD cannot be bypassed). "
        "Sessions: server-side cwd + env, persisted to disk and restored on boot; "
        "shared environments propagate live. "
        "The endpoint requires a bearer token (Authorization header)."
    )
    servers = cfg.setdefault("mcpServers", {})
    servers["bash-mcp"] = {
        "url": endpoint,
        "type": "streamable-http",
        "enabled": True,
        "configured": True,
        "headers": {"Authorization": f"Bearer {token}"},
        "description": desc,
    }
    mcp_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"  -> bash-mcp entry written (url: {endpoint}, bearer token in the headers)")
'
fi


# 5. Agent system_prompt addendum (info-only step — see NOTES)
#
# The bash-mcp addendum (infra/system-prompt-addendum.md) is the canonical rule
# text that the mavis agent should have appended to its system_prompt. The
# installer does NOT auto-apply it: the mavis CLI on both WSL and Windows does
# not expose an `agent update` subcommand (the WSL `mavis` is the IDE launcher,
# the Windows `mavis.cmd` references a daemon/cli.js that is not bundled). The
# apply is performed by the desktop mavis tool (`mavis agent update mavis ...`)
# which the orchestrator (or the user) runs once per environment.
#
# This step:
#   1. Reports whether the addendum file exists.
#   2. Prints the canonical mavis agent update command for the user to run.
#   3. Skips silently on --dry-run (only prints the path).
echo ""
echo "[5/5] Agent system_prompt addendum (info-only)"
ADDENDUM="$INFRA/system-prompt-addendum.md"
if [ ! -f "$ADDENDUM" ]; then
    echo "  ! $ADDENDUM missing — installer is broken, file a bug"
elif [ "$DRY_RUN" = "1" ]; then
    echo "  [DRY-RUN] would report on $ADDENDUM and print manual command"
else
    ADDENDUM_BYTES=$(wc -c < "$ADDENDUM")
    ADDENDUM_SHA=$(sha256sum "$ADDENDUM" | awk '{print $1}')
    echo "  -> addendum ready: $ADDENDUM ($ADDENDUM_BYTES bytes, sha256:${ADDENDUM_SHA:0:16}...)"
    echo ""
    echo "  Manual apply (run once per environment with the desktop mavis tool):"
    echo "    # 1. snapshot current system_prompt for rollback"
    echo "    mavis agent get mavis --output json > /tmp/mavis-before.json"
    echo ""
    echo "    # 2. build the new system_prompt (current + addendum)"
    echo "    python3 -c \'"
    echo "      import json, pathlib"
    echo "      cfg = json.loads(pathlib.Path("/tmp/mavis-before.json").read_text())"
    echo "      sp  = cfg["response"]["agent"]["systemPrompt"]"
    echo "      add = pathlib.Path("$ADDENDUM").read_text().rstrip()"
    echo "      new = sp + "\\n\\n" + add"
    echo "      pathlib.Path("/tmp/mavis-after.json").write_text(json.dumps({"
    echo "          "agent_name": "mavis","
    echo "          "system_prompt": new"
    echo "      }))"
    echo "      print(len(new), "chars")"
    echo "    \'"
    echo ""
    echo "    # 3. apply (desktop mavis tool, not this CLI)"
    echo "    mavis agent update mavis --system_prompt \"\$(cat /tmp/mavis-after.json | python3 -c \'import json,sys;print(json.load(sys.stdin)["system_prompt"])\')\""
    echo ""
    echo "  Idempotent: rerun after apply is a no-op if the addendum marker"
    echo "  (\"Hard Tool Constraints — bash-mcp vs PowerShell\") already exists"
    echo "  in the agent\'s system_prompt."
fi

# 6. Manual step for the mavis runtime registry (Windows-side; always printed)
echo ""
echo "============================================================"
echo "Manual step required from Windows PowerShell (as the user):"
echo ""
cat <<MCEOF
  mavis mcp create bash-mcp \`
    --transport streamable-http \`
    --url http://127.0.0.1:54321/mcp/ \`
    --enabled true \`
    --description "WSL bash executor \u2014 REQUIRED for any WSL command. Tools (v0.11.0, 17): bash_run_command, bash_check_env, bash_list_binaries, bash_which, bash_mcp_status, bash_mcp_classify, bash_mcp_audit_read, bash_mcp_session_create/run/destroy/list, bash_mcp_session_fork, bash_mcp_env_share/list/delete, bash_mcp_session_bind_env. DO NOT use \`wsl -d ... -- bash -c \"...\"\` from PowerShell \u2014 quoting, UTF-16, and PATH bugs. Call bash_run_command({command: \"...\"}). Safety: denylist + timeouts + output cap; pass dangerous=true to bypass soft denylist. The endpoint requires a bearer token."
MCEOF
echo ""
echo "(If bash-mcp is already registered, this is a no-op update.)"
echo ""
echo ""
echo "The server also requires a bearer token (v1.0). This installer writes it into"
echo "the mcp.json entry as an Authorization header. To do it by hand:"
echo "    token=\$(cat ~/.local/share/bash-mcp/auth_token)"
echo ""
echo "OPTIONAL: a dedicated Auto-start task (the SemanticMemory-WSL-Bootstrap"
echo "  task already starts bash-mcp, so this is only for standalone installs)"
echo "  Run as Administrator from PowerShell:"
echo "    powershell -ExecutionPolicy Bypass -File $REPO_ROOT\\infra\\windows\\install-task.ps1"
echo ""
echo "  This registers a Task Scheduler entry that invokes the WSL-side launcher.sh"
echo "  on every Windows logon (60s delay), keeping the server running in a screen session."
echo "============================================================"
echo ""
echo "Verify after running for real:"
echo "  bash /home/jbecerra/projects/bash-mcp/infra/launcher.sh   # idempotent, safe to re-run"
echo "  screen -ls                                               # expect a 'bash-mcp' session"
echo "  mavis mcp list  (from PowerShell)"
echo "  curl http://${WSL_IP}:54321/mcp/  (initialize MCP, then tools/list)"
echo ""

if [ "$DRY_RUN" = "1" ]; then
    echo "DRY-RUN COMPLETE. Re-run without --dry-run to apply."
else
    echo "Done."
fi
