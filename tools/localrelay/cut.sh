#!/bin/sh
# Cuts the local relay off from the core and back, for trying REACH:
# `cut.sh on` freezes the core relay container, so the local
# relay's link up goes silent; `cut.sh off` lets it run again. Desks at the
# core keep their sessions if it is off again within about 30 s.
set -eu
case ${1:-} in
    on) docker pause portalis-comrelay-1 >/dev/null && echo "core relay frozen: the local relay is cut off" ;;
    off) docker unpause portalis-comrelay-1 >/dev/null && echo "core relay running again" ;;
    *) echo "usage: cut.sh on|off"; exit 2 ;;
esac
