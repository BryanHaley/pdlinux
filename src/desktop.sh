#!/bin/bash
# desktop.sh - launchd as pid 1 on a system tree, a compositor, then MenuBar, Dock and Finder, all under pdlinux
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
#
# desktop.sh start ROOT   boot ROOT (a system tree with the desktop packages) and show the desktop
# desktop.sh stop         end what start began
# desktop.sh run APP...   start one more app, a path under ROOT such as Applications/Calculator.app/Contents/MacOS/Calculator
#
# PDLINUX     the loader binary, default ./pdlinux next to this script's build
# PD_RUN      a private directory for sockets, state and logs, default /tmp/pdlinux-desktop-$UID
# PD_SWAY     a sway binary for a headless compositor; leave unset to use the WAYLAND_DISPLAY already running
# PD_SIZE     the headless output size, default 1280x800

set -u
run=${PD_RUN:-/tmp/pdlinux-desktop-$(id -u)}
loader=${PDLINUX:-$(dirname "$0")/pdlinux}
size=${PD_SIZE:-1280x800}
pids=$run/pids

apps="System/Library/CoreServices/MenuBar.app/Contents/MacOS/MenuBar
System/Library/CoreServices/Dock.app/Contents/MacOS/Dock
System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"

launch() { # root app
	PDLINUX_ROOTLESS=1 PDLINUX_ROOT=$1 XDG_RUNTIME_DIR=$run WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-1} \
		setsid "$loader" "$1/$2" >> "$run/$(basename "$2").log" 2>&1 &
	echo $! >> $pids
}

stop() {
	[ -f $pids ] || return 0
	while read -r p; do kill -9 -- "-$p" "$p" 2>/dev/null; done < $pids
	# what launchd started has its own sessions: those that carry this run directory in their environment
	for e in /proc/[0-9]*/environ; do
		[ -r "$e" ] || continue
		if tr '\0' '\n' < "$e" 2>/dev/null | grep -qx "XDG_RUNTIME_DIR=$run"; then
			p=${e#/proc/}; kill -9 "${p%/environ}" 2>/dev/null
		fi
	done 2>/dev/null
	rm -f $pids /dev/shm/pdlinux.$(id -u).*
}

case ${1:-} in
start)
	root=${2:?usage: desktop.sh start ROOT}
	[ -x "$root/sbin/launchd" ] || { echo "desktop.sh: no launchd in $root" >&2; exit 1; }
	mkdir -p $run && chmod 700 $run
	stop
	rm -f /dev/shm/pdlinux.$(id -u).*
	if [ -n "${PD_SWAY:-}" ]; then
		printf 'output HEADLESS-1 resolution %s\ndefault_border none\nfor_window [shell="xdg_shell"] floating enable\n' "$size" > $run/sway.conf
		XDG_RUNTIME_DIR=$run WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
			setsid "$PD_SWAY" -c $run/sway.conf > $run/sway.log 2>&1 &
		echo $! >> $pids
		for i in $(seq 50); do [ -S $run/wayland-1 ] && break; sleep 0.2; done
		export WAYLAND_DISPLAY=wayland-1
	fi
	PDLINUX_ROOTLESS=1 PATH=/bin:/usr/bin PDLINUX_ROOT=$root XDG_RUNTIME_DIR=$run \
		setsid "$loader" --pid1 "$root/sbin/launchd" > $run/launchd.log 2>&1 &
	echo $! >> $pids
	sleep 9
	for a in $apps; do
		launch "$root" "$a"
		sleep 3
	done
	echo "desktop.sh: up, logs in $run, WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-1}"
	;;
run)
	root=${PD_ROOT:?set PD_ROOT to the tree given to start}
	shift
	for a in "$@"; do launch "$root" "$a"; done
	;;
stop)
	stop
	;;
*)
	sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
