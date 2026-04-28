#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="$INSTALL_DIR/.venv"
BIN="$HOME/.local/bin"
SERVICE=false

usage() {
    cat <<'EOF'
Usage: bash install.sh [--service]

Installs the local Python environment and links the pf CLI into ~/.local/bin.

Options:
  --service   Install a user-level systemd service for the local filter server
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --service)
            SERVICE=true
            shift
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

echo "==> Creating virtual environment..."
python3 -m venv "$VENV"

echo "==> Installing dependencies..."
"$VENV/bin/pip" install --quiet --upgrade pip
if python3 -c "import torch; assert torch.cuda.is_available()" 2>/dev/null; then
    echo "    GPU detected - installing CUDA torch"
    "$VENV/bin/pip" install --quiet torch
else
    echo "    No GPU detected - installing CPU-only torch"
    "$VENV/bin/pip" install --quiet torch --index-url https://download.pytorch.org/whl/cpu
fi
"$VENV/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"

echo "==> Linking pf to $BIN..."
mkdir -p "$BIN"
ln -sf "$INSTALL_DIR/pf" "$BIN/pf"
chmod +x "$INSTALL_DIR/pf"

if $SERVICE; then
    if command -v systemctl >/dev/null 2>&1; then
        SERVICE_FILE="$HOME/.config/systemd/user/privacy-filter.service"
        mkdir -p "$(dirname "$SERVICE_FILE")"
        cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Privacy Filter Service
After=network.target

[Service]
ExecStart=$VENV/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005
WorkingDirectory=$INSTALL_DIR
Restart=on-failure

[Install]
WantedBy=default.target
EOF
        systemctl --user daemon-reload
        systemctl --user enable --now privacy-filter
        echo "==> Service installed and started (systemctl --user status privacy-filter)"
    else
        echo "systemctl not found; skipping service installation." >&2
    fi
fi

cat <<EOF

Done. Next steps:
  1. Review docs/installation.md for host-specific setup.
  2. Start the server:
     $VENV/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005
  3. Configure your host using files under install/.
  4. pf is available at:
     $BIN/pf
EOF
