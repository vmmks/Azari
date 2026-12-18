#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'Run sudo bash install.sh'; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --menu-only ) ]] || { echo 'Usage: sudo bash install.sh [--menu-only]'; exit 1; }
/usr/bin/python3 -c 'import ssl,sys; assert sys.version_info >= (3,11) and ssl.HAS_TLSv1_3'
command -v openssl >/dev/null
test -d /run/systemd/system
install -d -m 700 /etc/azari
install -d -m 755 /opt/azari /usr/local/sbin /usr/local/bin
if [[ ${1:-} == --menu-only ]]; then
    test -f /opt/azari/azari.py && test -f /etc/systemd/system/azari@.service || { echo 'Existing Azari installation required'; exit 1; }
    grep -q '^def loopback(' /opt/azari/azari.py || { echo 'Local IP requires core 0.6. Run sudo bash install.sh without --menu-only.'; exit 1; }
else
    install -m 644 azari.py /opt/azari/.azari-new
    mv -f /opt/azari/.azari-new /opt/azari/azari.py
    install -m 644 azari@.service /etc/systemd/system/
    systemctl daemon-reload
fi
install -m 755 menu.py /usr/local/sbin/.azari-menu-new
mv -f /usr/local/sbin/.azari-menu-new /usr/local/sbin/azari
ln -sfn ../sbin/azari /usr/local/bin/azari
echo 'Azari console installed. Existing profiles and running services are unchanged.'
[[ ${AZARI_NO_MENU:-0} == 1 ]] || exec /usr/local/sbin/azari
