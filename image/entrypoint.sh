#!/bin/bash
# Prepares the display, proves the isolation works, then starts the agent.
set -euo pipefail

mkdir -p ~/work /tmp/iaa
iaa-guard install
printf '%s\n' "$IAA_VNC_PASSWORD" | tigervncpasswd -f > /tmp/iaa/vncpasswd
chmod 600 /tmp/iaa/vncpasswd
unset IAA_FILES IAA_VNC_PASSWORD

export DISPLAY=:99
Xtigervnc :99 -geometry 1440x900 -depth 24 -localhost=1 -rfbport 5900 \
  -SecurityTypes VncAuth -PasswordFile /tmp/iaa/vncpasswd -AlwaysShared >/tmp/iaa/vnc.log 2>&1 &
for _ in $(seq 100); do [ -S /tmp/.X11-unix/X99 ] && break; sleep 0.05; done
[ -S /tmp/.X11-unix/X99 ] || { echo "iaa: the virtual display did not start" >&2; cat /tmp/iaa/vnc.log >&2; exit 1; }
openbox --config-file /etc/iaa/openbox.xml >/tmp/iaa/openbox.log 2>&1 &
websockify --web /usr/share/novnc 6080 127.0.0.1:5900 >/tmp/iaa/novnc.log 2>&1 &

mkfifo -m 600 /tmp/iaa/netlog
iaa-guard netlog >/tmp/iaa/netlog.log 2>&1 &

iaa-guard selfcheck
unset IAA_POLICY IAA_MCP_ARGS

# The agent's screen will cover what iaa printed so far.
if [ -t 0 ]; then
  read -rsp 'Press Enter to start the agent (Ctrl-C to quit)...' _
  echo
fi

cd ~/work
exec "$@"
