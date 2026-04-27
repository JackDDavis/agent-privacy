#!/bin/bash
set -e

INSTALL_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="$INSTALL_DIR/.venv"
BIN="$HOME/.local/bin"

echo "==> Creating virtual environment..."
python3 -m venv "$VENV"

echo "==> Installing dependencies..."
if python3 -c "import torch; assert torch.cuda.is_available()" 2>/dev/null; then
    echo "    GPU detected — installing CUDA torch"
    "$VENV/bin/pip" install --quiet torch transformers accelerate safetensors fastapi "uvicorn[standard]" requests
else
    echo "    No GPU — installing CPU-only torch (smaller download)"
    "$VENV/bin/pip" install --quiet torch --index-url https://download.pytorch.org/whl/cpu
    "$VENV/bin/pip" install --quiet transformers accelerate safetensors fastapi "uvicorn[standard]" requests
fi

echo "==> Linking pf to $BIN..."
mkdir -p "$BIN"
ln -sf "$INSTALL_DIR/pf" "$BIN/pf"
chmod +x "$INSTALL_DIR/pf"

# Optional: install systemd service for the filter server
if command -v systemctl &>/dev/null && [ "$1" = "--service" ]; then
    SERVICE_FILE="$HOME/.config/systemd/user/privacy-filter.service"
    mkdir -p "$(dirname "$SERVICE_FILE")"
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Privacy Filter Service
After=network.target

[Service]
ExecStart=$VENV/bin/uvicorn main:app --host 127.0.0.1 --port 8005
WorkingDirectory=$INSTALL_DIR
Restart=on-failure

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now privacy-filter
    echo "==> Service installed and started (systemctl --user status privacy-filter)"
fi

echo ""
echo "Done. Next steps:"
echo "  1. Start the server:"
echo "     $VENV/bin/uvicorn main:app --host 127.0.0.1 --port 8005"
echo "  Or install as a background service (auto-starts on login):"
echo "     bash install.sh --service"
echo ""
echo "  2. The model (~2.8GB) downloads on first server start."
echo "  3. pf is ready at: $BIN/pf"
