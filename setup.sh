#!/usr/bin/env bash
# setup.sh — create venv and install Python dependencies

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[*] Creating virtual environment at venv/ ..."
python3 -m venv venv

echo "[*] Activating venv and installing dependencies ..."
source venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements.txt

echo ""
echo "[+] Setup complete."
echo "    Activate with:  source venv/bin/activate"
echo "    Run tool with:  python imgforensics.py <image> [options]"
echo ""
echo "[*] Checking system tools ..."
TOOLS=(file identify exiftool binwalk steghide stegseek zsteg zbarimg strings xxd foremost scalpel outguess outguess-recover stegsnow pngcheck ffmpeg convert)
MISSING=()
for t in "${TOOLS[@]}"; do
    if command -v "$t" &>/dev/null; then
        echo "    [✓] $t"
    else
        echo "    [✗] $t  (not found — install: sudo apt install <package>)"
        MISSING+=("$t")
    fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
    echo ""
    echo "[!] Missing tools: ${MISSING[*]}"
    echo "    Run: sudo apt-get install -y zsteg binwalk steghide stegseek exiftool zbar-tools foremost scalpel outguess stegsnow pngcheck ffmpeg imagemagick"
fi
