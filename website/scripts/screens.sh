#!/bin/bash
# Regenerate the screenshots in public/images/screens: SmallGrid Community with demo data for a fictional
# utility, and an engine report from the lab. Needs uv, Chrome or Chromium, and the lab reports
# (run scripts/lab_data.py first). Usage: website/scripts/screens.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TMP=$(mktemp -d)
OUT=$ROOT/website/public/images/screens
CHROME=${CHROME:-$(command -v google-chrome || command -v chromium || echo "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")}
PORT=${PORT:-8766}
mkdir -p "$TMP/raw" "$OUT"

export SMALLGRID_DB=$TMP/demo.db SMALLGRID_DATA_DIR=$TMP/data SMALLGRID_EXPOSURE_PROVIDER=demo
cd "$ROOT/community"
uv run smallgrid-community serve --port $PORT > "$TMP/serve.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$TMP"' EXIT
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:$PORT/healthz && break; sleep 0.25; done

B=http://127.0.0.1:$PORT
loc=$(curl -s -o /dev/null -w '%{redirect_url}' -X POST \
  --form-string name='Pine Hollow Water District' --form-string state=TX --form-string population=2400 \
  --form-string system_type=drinking --form-string has_scada=yes --form-string remote_access=yes \
  --form-string manual_hours=8to24 $B/start)
A=${loc%/}


post() { curl -s -o /dev/null -X POST "$@"; }
post $A/assess/1 --form-string exposure-direct=no --form-string exposure-vpn=partly --form-string exposure-off=unsure
post $A/assess/2 --form-string assess-yearly=no --form-string assess-hygiene=no
post $A/assess/3 --form-string pw-default=partly --form-string pw-individual=no --form-string pw-mfa=no
post $A/assess/4 --form-string inv-ot=partly --form-string inv-it=yes --form-string inv-map=no
post $A/assess/5 --form-string ir-plan=no --form-string ir-manual=yes --form-string ir-exercise=no
post $A/assess/6 --form-string bk-ot=partly --form-string bk-offline=no --form-string bk-test=no
post $A/assess/7 --form-string vuln-it=yes --form-string vuln-ot=unsure --form-string vuln-av=yes
post $A/assess/8 --form-string train-staff=partly --form-string train-report=yes
post $A/contacts \
  --form-string lead='Jordan Rivera, chief operator · 555-0142' \
  --form-string backup='Sam Ortiz, operator · 555-0147' \
  --form-string manager='Board president · 555-0110' \
  --form-string integrator='Example Controls (24/7) · 555-0199' \
  --form-string it='County IT office · 555-0123' \
  --form-string state='State drinking water program · 555-0100' \
  --form-string fbi='FBI field office · 555-0180' \
  --form-string police='Sheriff non-emergency · 555-0111'
post $A/exposure
post $A/settings --form-string name='Pine Hollow Water District' --form-string state=TX --form-string population=2400 \
  --form-string system_type=drinking --form-string has_scada=yes --form-string remote_access=yes \
  --form-string manual_hours=8to24 --form-string email=operator@example.org

shot() { # name url height
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
    --blink-settings=preferredColorScheme=1 --window-size=1280,$3 --virtual-time-budget=3000 \
    --screenshot="$TMP/raw/$1.png" "$2" 2>/dev/null
}
shot community-landing "$B/" 900
shot community-dashboard "$A" 1150
shot community-assess "$A/assess/3" 1050
shot community-exposure "$A/exposure" 1250
shot community-plan "$A/plan" 1250
shot community-tabletop "$A/tabletop?scenario=remote-takeover" 1150
shot community-report "$A/report" 1250
shot engine-report "file://$ROOT/website/public/examples/lab/s1_remote_setpoint.html" 1300

cd "$ROOT"
uv run -q --no-project --with pillow python - "$TMP/raw" "$OUT" <<'EOF'
import sys
from pathlib import Path
from PIL import Image
src, out = Path(sys.argv[1]), Path(sys.argv[2])
for p in sorted(src.glob("*.png")):
    im = Image.open(p).convert("RGB")
    im = im.resize((1600, round(im.height * 1600 / im.width)), Image.LANCZOS)
    target = out / (p.stem + ".webp")
    im.save(target, "WEBP", quality=82, method=6)
    print(f"{target.name} {im.size[0]}x{im.size[1]} {target.stat().st_size // 1024} KB")
EOF
