#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'Run sudo bash install.sh'; exit 1; }
/usr/bin/python3 -c 'import ssl,sys; assert sys.version_info >= (3,11) and ssl.HAS_TLSv1_3'
command -v openssl >/dev/null
test -d /run/systemd/system
install -d -m 700 /etc/azari
install -d -m 755 /opt/azari /usr/local/sbin
install -m 644 azari.py /opt/azari/
install -m 755 menu.py /usr/local/sbin/azari
install -m 644 azari@.service /etc/systemd/system/
systemctl daemon-reload
exec /usr/local/sbin/azari
