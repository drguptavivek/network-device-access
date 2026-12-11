#!/usr/bin/env bash
# Start device emulators for trying the gateway without real hardware (lab use only).
#   vCenter  https://127.0.0.1:8989  user ro@vsphere.local   (VMware vcsim)
#   ESXi     https://127.0.0.1:8990  user root               (VMware vcsim -esx)
#   Cisco    ssh 127.0.0.1:6001      user ro                 (FakeNOS, cisco_ios)
#   Arista   ssh 127.0.0.1:6002      user ro                 (FakeNOS, arista_eos)
#   BMC      https://127.0.0.1:8443  user admin              (OpenStack sushy-tools, Redfish)
# Passwords are in lab.env. Needs uv, openssl and the vcsim binary on PATH (see README.md).
set -euo pipefail
cd "$(dirname "$0")"
source ./lab.env
WORK=.work; mkdir -p "$WORK"

command -v vcsim >/dev/null || { echo "vcsim not found on PATH; see lab/README.md"; exit 1; }
[ -x "$WORK/venv/bin/python" ] || { uv venv -q "$WORK/venv"; uv pip install -q --python "$WORK/venv/bin/python" fakenos sushy-tools; }

start() {  # name, command...
  local name=$1; shift
  nohup "$@" > "$WORK/$name.log" 2>&1 & echo $! > "$WORK/$name.pid"
  echo "started $name (pid $(cat "$WORK/$name.pid"), log $WORK/$name.log)"
}

# vcsim in vCenter mode splits the login at "@": give the bare name, log in as name@vsphere.local.
start vcenter vcsim -l 127.0.0.1:8989 -username ro -password "$LAB_VCENTER_PASSWORD"
start esxi vcsim -esx -l 127.0.0.1:8990 -username root -password "$LAB_ESXI_PASSWORD"

cat > "$WORK/fakenos.yaml" <<YAML
default:
  username: ro
  password: "$LAB_SWITCH_PASSWORD"
hosts:
  lab-cisco: {platform: cisco_ios, port: 6001}
  lab-arista: {platform: arista_eos, port: 6002}
YAML
start fakenos "$WORK/venv/bin/python" -c '
import sys, time
from fakenos import FakeNOS
FakeNOS(inventory=sys.argv[1]).start()
while True: time.sleep(3600)' "$WORK/fakenos.yaml"

[ -f "$WORK/bmc.crt" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/bmc.key" -out "$WORK/bmc.crt" \
  -days 365 -subj "/CN=lab-bmc" 2>/dev/null
"$WORK/venv/bin/python" -c "import bcrypt,sys;print('admin:'+bcrypt.hashpw(sys.argv[1].encode(),bcrypt.gensalt()).decode())" \
  "$LAB_BMC_PASSWORD" > "$WORK/htpasswd"
printf 'SUSHY_EMULATOR_FAKE_DRIVER = True\nSUSHY_EMULATOR_AUTH_FILE = "%s"\n' "$PWD/$WORK/htpasswd" > "$WORK/sushy.conf"
start bmc "$WORK/venv/bin/sushy-emulator" --config "$WORK/sushy.conf" -i 127.0.0.1 -p 8443 \
  --ssl-certificate "$WORK/bmc.crt" --ssl-key "$WORK/bmc.key"
echo "Emulators running. Next: uv run python lab/register.py   (stop with lab/stop.sh)"
