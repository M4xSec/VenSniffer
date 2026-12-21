#!/usr/bin/env zsh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
VENSNIFFER_PATH="$SCRIPT_DIR/vensniffer"
osascript -e "do shell script \"'$VENSNIFFER_PATH' >/dev/null 2>&1 &\" with prompt \"Real-time network traffic monitor and intrusion detector.\" with administrator privileges"
