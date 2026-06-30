#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="$INSTALL_DIR/.venv"
BIN="$HOME/.local/bin"
CONFIG_DIR="$HOME/.config/privacy-filter"
GENERATED_DIR="$CONFIG_DIR/generated"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
SERVICE_FILE="$SYSTEMD_USER_DIR/privacy-filter.service"
DEFAULT_FILTER_HOST="${PRIVACY_FILTER_HOST:-http://localhost:8005}"

SERVICE=false
FORCE_HOST_CONFIG=false
HOOKS_ONLY=false
HOST_MODE="all"
BACKEND_MODE="both"

usage() {
    cat <<'EOF'
Usage: bash install.sh [options]

Installs the local Python environment, links the pf CLI, stages backend config files,
and installs or renders host integration files for Claude Code and Codex.

Options:
  --hooks-only             Skip torch and filter service; install hooks and pii-guard only
  --service                Install a user-level systemd service for the local filter server
  --host <claude|codex|copilot|all|none>
                           Select which host configs to install or render (default: all)
  --backend <direct|openclaw|both|none>
                           Select which backend config examples to install (default: both)
  --force-host-config      Overwrite existing host config files after making a timestamped backup
  -h, --help               Show this help
EOF
}

install_backend_config() {
    local source_file="$1"
    local target_file="$2"

    mkdir -p "$(dirname "$target_file")"
    if [[ -f "$target_file" ]]; then
        echo "==> Keeping existing backend config: $target_file"
    else
        cp "$source_file" "$target_file"
        echo "==> Installed backend config: $target_file"
    fi
}

install_filter_config() {
    local target_file="$CONFIG_DIR/config.json"
    if [[ -f "$target_file" ]]; then
        echo "==> Keeping existing filter config: $target_file"
    else
        cat > "$target_file" <<EOF
{
  "filter_host": "$DEFAULT_FILTER_HOST"
}
EOF
        echo "==> Installed filter config: $target_file"
    fi
}

render_template() {
    local template_file="$1"
    sed "s#<repo>#$INSTALL_DIR#g" "$template_file"
}

write_service_file() {
    mkdir -p "$SYSTEMD_USER_DIR"
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Privacy Filter Service
After=network.target

[Service]
ExecStart=$VENV/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005
WorkingDirectory=$INSTALL_DIR
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF
}

install_host_config() {
    local template_file="$1"
    local target_file="$2"
    local rendered_file="$3"
    local label="$4"

    mkdir -p "$(dirname "$target_file")" "$(dirname "$rendered_file")"
    render_template "$template_file" > "$rendered_file"

    if [[ ! -f "$target_file" ]]; then
        cp "$rendered_file" "$target_file"
        echo "==> Installed $label config: $target_file"
        return
    fi

    if $FORCE_HOST_CONFIG; then
        local backup_file="${target_file}.bak.$(date +%s)"
        cp "$target_file" "$backup_file"
        cp "$rendered_file" "$target_file"
        echo "==> Replaced $label config: $target_file"
        echo "    Backup saved to: $backup_file"
        return
    fi

    echo "==> Existing $label config detected at $target_file"
    echo "    Rendered candidate written to: $rendered_file"
    echo "    Review and merge it manually, or rerun with --force-host-config"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --hooks-only)
            HOOKS_ONLY=true
            shift
            ;;
        --service)
            SERVICE=true
            shift
            ;;
        --force-host-config)
            FORCE_HOST_CONFIG=true
            shift
            ;;
        --host)
            HOST_MODE="${2:-}"
            shift 2
            ;;
        --backend)
            BACKEND_MODE="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

case "$HOST_MODE" in
    claude|codex|copilot|all|none) ;;
    *)
        echo "Invalid --host value: $HOST_MODE" >&2
        usage >&2
        exit 1
        ;;
esac

case "$BACKEND_MODE" in
    direct|openclaw|both|none) ;;
    *)
        echo "Invalid --backend value: $BACKEND_MODE" >&2
        usage >&2
        exit 1
        ;;
esac

echo "==> Creating virtual environment..."
python3 -m venv "$VENV"

echo "==> Installing dependencies..."
"$VENV/bin/pip" install --quiet --upgrade pip
if $HOOKS_ONLY; then
    echo "    Hooks-only mode — skipping torch and filter service"
    "$VENV/bin/pip" install --quiet -r "$INSTALL_DIR/requirements-core.txt"
else
    if python3 -c "import torch; assert torch.cuda.is_available()" 2>/dev/null; then
        echo "    GPU detected - installing CUDA torch"
        "$VENV/bin/pip" install --quiet torch
    else
        echo "    No GPU detected - installing CPU-only torch"
        "$VENV/bin/pip" install --quiet torch --index-url https://download.pytorch.org/whl/cpu
    fi
    "$VENV/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"
fi
"$VENV/bin/pip" install --quiet -e "$INSTALL_DIR/agent-tools/pii-guard"

echo "==> Linking pf to $BIN..."
mkdir -p "$BIN"
ln -sf "$INSTALL_DIR/pf" "$BIN/pf"
chmod +x "$INSTALL_DIR/pf"

mkdir -p "$CONFIG_DIR" "$GENERATED_DIR"
install_filter_config

case "$BACKEND_MODE" in
    direct)
        install_backend_config \
            "$INSTALL_DIR/install/config/direct_inference.example.json" \
            "$CONFIG_DIR/direct_inference.json"
        ;;
    openclaw)
        install_backend_config \
            "$INSTALL_DIR/install/config/agent.example.json" \
            "$CONFIG_DIR/agent.json"
        ;;
    both)
        install_backend_config \
            "$INSTALL_DIR/install/config/direct_inference.example.json" \
            "$CONFIG_DIR/direct_inference.json"
        install_backend_config \
            "$INSTALL_DIR/install/config/agent.example.json" \
            "$CONFIG_DIR/agent.json"
        ;;
    none)
        echo "==> Skipping backend config install"
        ;;
esac

case "$HOST_MODE" in
    claude)
        install_host_config \
            "$INSTALL_DIR/install/claude/settings.json" \
            "$HOME/.claude/settings.json" \
            "$GENERATED_DIR/claude-settings.json" \
            "Claude Code"
        ;;
    codex)
        install_host_config \
            "$INSTALL_DIR/install/codex/hooks.json" \
            "$HOME/.codex/hooks.json" \
            "$GENERATED_DIR/codex-hooks.json" \
            "Codex"
        ;;
    copilot)
        install_host_config \
            "$INSTALL_DIR/install/copilot/settings.json" \
            "$HOME/.copilot/settings.json" \
            "$GENERATED_DIR/copilot-settings.json" \
            "Copilot CLI"
        ;;
    all)
        install_host_config \
            "$INSTALL_DIR/install/claude/settings.json" \
            "$HOME/.claude/settings.json" \
            "$GENERATED_DIR/claude-settings.json" \
            "Claude Code"
        install_host_config \
            "$INSTALL_DIR/install/codex/hooks.json" \
            "$HOME/.codex/hooks.json" \
            "$GENERATED_DIR/codex-hooks.json" \
            "Codex"
        install_host_config \
            "$INSTALL_DIR/install/copilot/settings.json" \
            "$HOME/.copilot/settings.json" \
            "$GENERATED_DIR/copilot-settings.json" \
            "Copilot CLI"
        ;;
    none)
        echo "==> Skipping host config install"
        ;;
esac

if $SERVICE; then
    if command -v systemctl >/dev/null 2>&1; then
        write_service_file
        systemctl --user daemon-reload
        systemctl --user enable --now privacy-filter
        echo "==> Service installed and started (systemctl --user status privacy-filter)"
    else
        echo "systemctl not found; skipping service installation." >&2
    fi
fi

cat <<EOF

Done. Next steps:
  1. Review docs/installation.md for host-specific validation steps.
  2. If DIRECT is enabled, edit:
     $CONFIG_DIR/direct_inference.json
  3. Verify the configured filter service:
     curl -sf $DEFAULT_FILTER_HOST/health
  4. pf is available at:
     $BIN/pf

Generated host-config candidates, when needed, are written under:
  $GENERATED_DIR
EOF
