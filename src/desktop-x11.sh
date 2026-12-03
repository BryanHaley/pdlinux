#!/bin/bash
# desktop-x11.sh - launchd as pid 1 on a system tree, with every window an X window on the host's display
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
#
# desktop-x11.sh start ROOT     boot ROOT, nothing of the PureDarwin desktop shell starts: no Dock, no Finder desktop, no wallpaper
# desktop-x11.sh shell [ARG...]   zsh -l in the foreground on this terminal, the guest's own environment, as the tree's default
#             user (UID 501) unless PD_SHELL_USER names another account or is root
# desktop-x11.sh stop           end what start began
# desktop-x11.sh run APP [ARG...]   start one more app, a path under ROOT such as Applications/Calculator.app/Contents/MacOS/Calculator, or an absolute path
#
# DISPLAY     the X display the windows go to, with XAUTHORITY when it needs one; the window manager there places them
# PDLINUX     the loader binary, default ./pdlinux next to this script's build
# PD_RUN      a private directory for sockets, state and logs, default /tmp/pdlinux-desktop-$UID
# PD_MENUBAR  1 starts MenuBar, a bar across the top of the screen that serves the apps' menus; without it each window carries its own menu strip
# PD_X11_COMMAND  the key that acts as Command: super (default), alt or ctrl
#
# Everything started here gets PureDarwin's environment, not the host's. Only the display and PD_*/PDLINUX_* variables pass.

set -u
run=${PD_RUN:-/tmp/pdlinux-desktop-$(id -u)}
loader=${PDLINUX:-$(dirname "$0")/pdlinux}
pids=$run/pids
menubar=System/Library/CoreServices/MenuBar.app/Contents/MacOS/MenuBar

# host tools the launch needs, found before guestenv clears PATH to the guest one
setsid=$(command -v setsid) || { echo "$(basename "$0"): setsid not found" >&2; exit 1; }

guestenv() { # root, then the extra NAME=value pairs
	local keep=() v
	while IFS= read -r v; do keep+=("$v"); done < <(env | grep -E '^(PD_|PDLINUX)' | grep -vE '^(PDLINUX_ROOT|PDLINUX_ROOTLESS)=')
	# the host's own session for the one thing that must reach it, opening web links in its browser
	keep+=("PDLINUX_SESSION_SCRIPT=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")")
	for v in PATH DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR XDG_DATA_DIRS XDG_DATA_HOME XDG_CONFIG_HOME XDG_CURRENT_DESKTOP XDG_SESSION_TYPE BROWSER LANG; do
		[ -z "${!v:-}" ] || keep+=("PDLINUX_HOSTENV_$v=${!v}")
	done
	# the X cookie: the guest reaches host files through /Volumes/Linux, its own /tmp is the state directory
	local xauth=${XAUTHORITY:-$HOME/.Xauthority}
	[ ! -r "$xauth" ] || keep+=("XAUTHORITY=/Volumes/Linux$(realpath "$xauth")")
	env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root USER=root LOGNAME=root SHELL=/bin/zsh \
		TERM=xterm-256color LANG=en_US.UTF-8 TMPDIR=/tmp PDLINUX_ROOTLESS=1 PDLINUX_ROOT=$1 XDG_RUNTIME_DIR=$run \
		DISPLAY=${DISPLAY:?set DISPLAY} PD_WINDOWSERVER=x11 ${keep[@]+"${keep[@]}"} "${@:2}"
}

# the account the shell runs as: PD_SHELL_USER names one, the default is the tree's UID 501 account, and root (or a tree
# without one) keeps the shell root's. Sets acct, acct_uid, acct_gid and acct_home
shell_account() { # root
	local line want=${PD_SHELL_USER:-}
	[ "$want" != root ] || return 1
	if [ -n "$want" ]; then
		line=$(awk -F: -v n="$want" '$1 == n { print; exit }' "$1/etc/passwd" 2>/dev/null)
		[ -n "$line" ] || { echo "$(basename "$0"): no account $want in $1/etc/passwd" >&2; exit 1; }
	else
		line=$(awk -F: '$3 == 501 { print; exit }' "$1/etc/passwd" 2>/dev/null)
	fi
	[ -n "$line" ] || return 1
	IFS=: read -r acct _ acct_uid acct_gid _ acct_home _ <<< "$line"
	[ "$acct_uid" != 0 ]
}

launch() { # root app, a path under root or an absolute one
	case $2 in /*) app=$2;; *) app=$1/$2;; esac
	guestenv "$1" "$setsid" "$loader" "$app" "${@:3}" >> "$run/$(basename "$2").log" 2>&1 &
	echo $! >> $pids
}

# custom URL schemes an app declares are sent back into this session: pdlinux registers a per-user host handler for each
# when the app starts, stop undoes it
scheme_home() { getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6; }

restore_schemes() {
	local f s prev home data ours
	[ -d "$run/schemes" ] || return 0
	home=$(scheme_home); data=${XDG_DATA_HOME:-$home/.local/share}
	for f in "$run"/schemes/*; do
		[ -e "$f" ] || continue
		case $f in *.prev) continue;; esac
		s=$(basename "$f")
		prev=$(cat "$f.prev" 2>/dev/null)
		ours=
		[ "$(xdg-mime query default "x-scheme-handler/$s" 2>/dev/null)" != "pdlinux-url-$s.desktop" ] || ours=1
		rm -f "$data/applications/pdlinux-url-$s.desktop"
		if [ -n "$ours" ]; then
			if [ -n "$prev" ]; then
				xdg-mime default "$prev" "x-scheme-handler/$s" 2>/dev/null
			else
				sed -i "/^x-scheme-handler\/$s=pdlinux-url-$s.desktop\$/d" "${XDG_CONFIG_HOME:-$home/.config}/mimeapps.list" 2>/dev/null
			fi
		fi
	done
	rm -rf "$run/schemes"
}

stop() {
	restore_schemes
	[ -f $pids ] || return 0
	while read -r p; do kill -9 -- "-$p" "$p" 2>/dev/null; done < $pids
	# what launchd started has its own sessions: those that carry this run directory or this run's pid 1 in their environment,
	# found in one pass over /proc, a process each would take seconds on a busy host
	pats=(-e "XDG_RUNTIME_DIR=$run")
	while read -r p; do pats+=(-e "PDLINUX_PID1=$p"); done < $pids
	for e in $(grep -laxzF "${pats[@]}" /proc/[0-9]*/environ 2>/dev/null); do
		p=${e#/proc/}; p=${p%/environ}
		# not this script or what called it, which can carry the same directory
		[ "$p" = $$ ] || [ "$p" = $PPID ] || kill -9 "$p" 2>/dev/null
	done
	# the Mach broker is a daemon of its own with an empty environment: this run's is named by its pid file and socket
	if [ -r $run/pdlinux-machd.sock.pid ]; then
		p=$(cat $run/pdlinux-machd.sock.pid)
		case $p in ''|*[!0-9]*) ;; *)
			mpid=$p
			if [ -r /proc/$p/cmdline ] && tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -qxF "$(readlink /proc/$p/exe 2>/dev/null) --machd $run/pdlinux-machd.sock "; then
				kill -9 $p 2>/dev/null
			fi;;
		esac
	fi
	rm -f $pids $run/pdlinux-machd.sock $run/pdlinux-machd.sock.pid
	# only the memory and semaphores of this run's broker: another desktop's live in the same directory
	[ -z "${mpid:-}" ] || rm -f /dev/shm/pdlinux.$(id -u).$mpid.me* /dev/shm/pdlinux.$(id -u).$mpid.ps.* /dev/shm/sem.pd.$mpid.*
}

case ${1:-} in
start)
	root=${2:?usage: desktop-x11.sh start ROOT}
	[ -x "$root/sbin/launchd" ] || { echo "desktop-x11.sh: no launchd in $root" >&2; exit 1; }
	mkdir -p $run && chmod 700 $run
	stop
	# Preserve the guest's preferences and seed the system language on first use
	prefs=Library/Preferences/.GlobalPreferences.plist
	prefs_dst=${PDLINUX_STATE:-$run/pdlinux-state}/$prefs
	if [ -f "$root/$prefs" ] && [ ! -e "$prefs_dst" ] && [ ! -L "$prefs_dst" ]; then
		mkdir -p "${prefs_dst%/*}"
		(set -C; cat "$root/$prefs" > "$prefs_dst")
	fi
	# the tree's own jobs that make a desktop, argon-session (compositor, Dock, MenuBar, Terminal) and the console login,
	# are switched off in launchd's overrides database, so the host's window manager is the only shell
	for db in $run/pdlinux-state/var/db/launchd/org.puredarwin.launchd $run/pdlinux-state/var/db/launchd/com.apple.launchd; do
	mkdir -p $db
	{ echo '<?xml version="1.0" encoding="UTF-8"?>'
	  echo '<plist version="1.0"><dict>'
	  for label in org.puredarwin.argon org.puredarwin.console-login; do
		echo "<key>$label</key><dict><key>Disabled</key><true/></dict>"
	  done
	  echo '</dict></plist>'; } > $db/overrides.plist
	done
	guestenv "$root" PATH=/bin:/usr/bin "$setsid" "$loader" --pid1 "$root/sbin/launchd" > $run/launchd.log 2>&1 &
	echo $! >> $pids
	sleep 9
	if [ "${PD_MENUBAR:-0}" = 1 ]; then
		launch "$root" "$menubar"
		sleep 3
	fi
	echo "desktop-x11.sh: up, logs in $run, DISPLAY=$DISPLAY"
	;;
run)
	root=${PD_ROOT:?set PD_ROOT to the tree given to start}
	shift
	launch "$root" "$@"
	;;
shell)
	# an interactive login shell in the foreground on the caller's terminal, the desktop must be running
	root=${PD_ROOT:?set PD_ROOT to the tree given to start}
	shift
	# the host's cwd is on the Linux volume for the guest, and the terminal stays free of diagnostics and app output
	# as the tree's default user, in that user's gui domain when the tree has one, so what the shell starts reaches the
	# user's LaunchAgents; PD_SHELL_USER=root keeps root
	if shell_account "$root"; then
		mkdir -p "$run/pdlinux-state$acct_home"
		wrap=()
		[ ! -x "$root/usr/libexec/gui-session" ] || wrap=("$root/usr/libexec/gui-session" -u "$acct_uid")
		guestenv "$root" PWD="/Volumes/Linux$PWD" PDLINUX_LOG="${PDLINUX_LOG:-$run/pdlinux.log}" PD_APP_LOG_DIR="${PD_APP_LOG_DIR:-$run}" PATH=/bin:/sbin:/usr/bin:/usr/sbin \
			HOME=$acct_home USER=$acct LOGNAME=$acct PDLINUX_GUEST_UID=$acct_uid PDLINUX_GUEST_GID=$acct_gid \
			"$loader" ${wrap[@]+"${wrap[@]}"} "$root/bin/zsh" -l "$@"
	else
		guestenv "$root" PWD="/Volumes/Linux$PWD" PDLINUX_LOG="${PDLINUX_LOG:-$run/pdlinux.log}" PD_APP_LOG_DIR="${PD_APP_LOG_DIR:-$run}" PATH=/bin:/sbin:/usr/bin:/usr/sbin "$loader" "$root/bin/zsh" -l "$@"
	fi
	;;
open-url)
	# a link the host handed to the handler registered above: the app that declared its scheme gets it as an argument
	root=${PD_ROOT:?set PD_ROOT to the tree given to start}
	url=${2:?usage: open-url URL}
	app=$(cat "$run/schemes/$(printf '%s' "${url%%:*}" | tr 'A-Z' 'a-z')" 2>/dev/null) || exit 1
	launch "$root" "$app" "$url"
	wait
	;;
stop)
	# a Ctrl-C at the terminal reaches this too, and must not leave the run half stopped
	trap '' INT
	stop
	;;
*)
	sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
