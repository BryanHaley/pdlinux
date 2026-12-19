# bundle.nix - pdlinux as an end-user install and as an OCI image
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
{ pkgs, lib, pdlinux, systemTree, suffix ? "", tag ? "latest" }:

let
  # pdlinux-run [program [args]]: a Mach-O program on the system tree, zsh when none is given. A bare name is
  # looked up in the tree's bin directories, an absolute path in the tree first and then on the host
  run = pkgs.writeScriptBin "pdlinux-run" ''
    #!${pkgs.runtimeShell}
    set -eu
    # --sandbox: user and mount namespaces of the program's own, see below. --sandbox-dbus also passes the host's
    # session bus in
    sandbox=0 dbus=0
    while [ $# -gt 0 ]; do
      case $1 in
        --sandbox) sandbox=1 ;;
        --sandbox-dbus) sandbox=1 dbus=1 ;;
        *) break ;;
      esac
      shift
    done
    # the guest root is chosen and prepared here and nowhere else
    root=''${PDLINUX_ROOT:-${systemTree}}
    if [ -n "''${XDG_RUNTIME_DIR:-}" ] && [ -w "$XDG_RUNTIME_DIR" ]; then
      run=''${PD_RUN:-$XDG_RUNTIME_DIR/pdlinux}
    else
      run=''${PD_RUN:-''${HOME:-/tmp}/.local/state/pdlinux}
    fi
    # a home that cannot be written to, as with docker run --user, falls back to /tmp
    ${pkgs.coreutils}/bin/mkdir -p "$run/state" 2> /dev/null || { run=/tmp/pdlinux-$UID; ${pkgs.coreutils}/bin/mkdir -p "$run/state"; }
    [ $# -gt 0 ] || set -- /bin/zsh -l
    prog=$1
    shift
    case $prog in
      */*) ;;
      *) for d in /bin /usr/bin /sbin /usr/sbin; do
           if [ -e "$root$d/$prog" ]; then prog=$d/$prog; break; fi
         done ;;
    esac
    case $prog in
      /*) [ ! -e "$root$prog" ] || prog=$root$prog ;;
    esac
    bwrap=${pkgs.bubblewrap}/bin/bwrap
    if [ $sandbox = 1 ] && ! $bwrap --unshare-user --ro-bind /nix/store /nix/store --dev /dev ${pkgs.coreutils}/bin/true 2> /dev/null; then
      echo "pdlinux-run: no unprivileged user namespaces here, running without the sandbox" >&2
      sandbox=0
    fi
    # PDLINUX_CONTAINER=1, as the image sets it: the environment passes through, the container's user is the guest's
    # and its paths are the guest's where the root has nothing there
    if [ $sandbox = 0 ] && [ -n "''${PDLINUX_CONTAINER:-}" ]; then
      uid=$(${pkgs.coreutils}/bin/id -u) gid=$(${pkgs.coreutils}/bin/id -g)
      if [ "$uid" = 0 ]; then user=root home=/var/root; else user=$(${pkgs.coreutils}/bin/id -un 2> /dev/null || echo user) home=''${HOME:-/tmp}; fi
      [ "$home" != /root ] || home=/var/root
      cwd=$PWD
      [ ! -e "$root$cwd" ] || [ "$cwd" = / ] || cwd=/Volumes/Linux$cwd
      # every name lookup goes through mDNSResponder, so one runs for the whole container
      pidf=$run/mdnsd.pid
      if [ -e "$root/usr/sbin/mdnsd" ] && [ "$prog" != "$root/usr/sbin/mdnsd" ] &&
         ! { [ -f "$pidf" ] && kill -0 "$(${pkgs.coreutils}/bin/cat "$pidf")" 2> /dev/null; }; then
        ${pkgs.coreutils}/bin/env PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$home" USER="$user" PDLINUX_ROOTLESS=1 \
          PDLINUX_GUEST_UID="$uid" PDLINUX_GUEST_GID="$gid" PDLINUX_ROOT="$root" XDG_RUNTIME_DIR="$run" \
          PDLINUX_STATE="$run/state" ${pdlinux}/bin/pdlinux "$root/usr/sbin/mdnsd" -debug > /dev/null 2>&1 < /dev/null &
        echo $! > "$pidf"
        for _ in 1 2 3 4 5 6 7 8 9 10; do
          [ ! -S "$run/state/var/run/mDNSResponder" ] || break
          ${pkgs.coreutils}/bin/sleep 0.2
        done
      fi
      exec ${pkgs.coreutils}/bin/env PATH="''${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}" HOME="$home" USER="$user" LOGNAME="$user" \
        SHELL=/bin/zsh TERM="''${TERM:-xterm-256color}" LANG="''${LANG:-en_US.UTF-8}" TMPDIR="''${TMPDIR:-/tmp}" PWD="$cwd" \
        PDLINUX_ROOTLESS=1 PDLINUX_GUEST_UID="$uid" PDLINUX_GUEST_GID="$gid" PDLINUX_ROOT="$root" XDG_RUNTIME_DIR="$run" \
        PDLINUX_STATE="$run/state" ${pdlinux}/bin/pdlinux "$prog" "$@"
    fi
    if [ $sandbox = 0 ]; then
      # the host's cwd is on the Linux volume for the guest
      exec ${pkgs.coreutils}/bin/env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/var/root USER=root LOGNAME=root SHELL=/bin/zsh \
        TERM="''${TERM:-xterm-256color}" LANG=en_US.UTF-8 TMPDIR=/tmp PWD="/Volumes/Linux$PWD" \
        PDLINUX_ROOTLESS=1 PDLINUX_ROOT="$root" XDG_RUNTIME_DIR="$run" PDLINUX_STATE="$run/state" \
        ''${PDLINUX_LOG:+PDLINUX_LOG="$PDLINUX_LOG"} \
        ${pdlinux}/bin/pdlinux "$prog" "$@"
    fi

    # The sandbox sees the Nix store read-only, its own /dev, /tmp, /dev/shm and runtime directory, the host's home at
    # /Users/<login> and the root at /pdlinux/root. Nothing else of the host is there, so /Volumes/Linux is the
    # sandbox's own top.
    uid=$(${pkgs.coreutils}/bin/id -u)
    login=$(${pkgs.coreutils}/bin/id -un 2> /dev/null || echo "''${USER:-user}")
    sroot=/pdlinux/root
    xdg=/run/user/$uid
    # The sandbox's root: the system tree read-only under a writable layer, in PDLINUX_SANDBOX_UPPER when it names a
    # directory to keep and a fresh one for this run otherwise. The store's directories are read-only to everyone,
    # so the layer starts with a copy of each owned by the user. An APFS volume served by libapfsrw would be one more
    # choice here.
    if [ -n "''${PDLINUX_SANDBOX_UPPER:-}" ]; then
      upper=$PDLINUX_SANDBOX_UPPER keep=1
    else
      upper=$run/sandbox/$$ keep=0
    fi
    if [ ! -e "$upper/.pdlinux-dirs" ]; then
      ${pkgs.coreutils}/bin/mkdir -p "$upper/upper" "$upper/work"
      (cd "$root" && ${pkgs.findutils}/bin/find . -type d) | (cd "$upper/upper" && ${pkgs.findutils}/bin/xargs -d '\n' ${pkgs.coreutils}/bin/mkdir -p)
      : > "$upper/.pdlinux-dirs"
    fi
    rootargs=(--overlay-src "$root" --overlay "$upper/upper" "$upper/work" "$sroot")
    case $prog in
      "$root"/*) prog=$sroot''${prog#"$root"} ;;
    esac
    home=$sroot/Users/$login
    cwd=$home guest_cwd=/Users/$login
    case $PWD/ in
      "$HOME"/*) cwd=$home''${PWD#"$HOME"} guest_cwd=/Users/$login''${PWD#"$HOME"} ;;
    esac
    extra=()
    bus_env=()
    if [ $dbus = 1 ]; then
      bus=''${DBUS_SESSION_BUS_ADDRESS:-unix:path=''${XDG_RUNTIME_DIR:-/nonexistent}/bus}
      bus=''${bus#unix:path=}
      bus=''${bus%%,*}
      if [ -S "$bus" ]; then
        extra+=(--ro-bind "$bus" "$xdg/bus")
        bus_env=(DBUS_SESSION_BUS_ADDRESS="unix:path=$xdg/bus")
      fi
    fi
    if [ -n "''${WAYLAND_DISPLAY:-}" ] && [ -S "''${XDG_RUNTIME_DIR:-}/$WAYLAND_DISPLAY" ]; then
      extra+=(--ro-bind "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" "$xdg/$WAYLAND_DISPLAY")
      bus_env+=(WAYLAND_DISPLAY="$WAYLAND_DISPLAY")
    fi
    rc=0
    $bwrap --unshare-user --unshare-ipc --unshare-pid --unshare-uts --die-with-parent \
      --ro-bind /nix/store /nix/store --proc /proc --dev /dev --dev-bind-try /dev/dri /dev/dri --ro-bind-try /sys /sys \
      --tmpfs /tmp --tmpfs /dev/shm --perms 0700 --tmpfs "$xdg" \
      --ro-bind-try /etc/resolv.conf /etc/resolv.conf --ro-bind-try /etc/hosts /etc/hosts \
      "''${rootargs[@]}" --bind "$HOME" "$home" "''${extra[@]}" --chdir "$cwd" \
      ${pkgs.coreutils}/bin/env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME="/Users/$login" USER=root LOGNAME=root \
        SHELL=/bin/zsh TERM="''${TERM:-xterm-256color}" LANG=en_US.UTF-8 TMPDIR=/tmp PWD="$guest_cwd" \
        PDLINUX_ROOTLESS=1 PDLINUX_ROOT="$sroot" XDG_RUNTIME_DIR="$xdg" PDLINUX_STATE="$xdg/pdlinux/state" \
        ''${PDLINUX_LOG:+PDLINUX_LOG="$PDLINUX_LOG"} "''${bus_env[@]}" \
        ${pdlinux}/bin/pdlinux "$prog" "$@" || rc=$?
    # the overlay's work directory is left with entries only the kernel's copy can remove
    [ $keep = 1 ] || { ${pkgs.coreutils}/bin/chmod -R u+rwx "$upper" 2> /dev/null || :; ${pkgs.coreutils}/bin/rm -rf "$upper"; }
    exit $rc
  '';
  shell = pkgs.writeScriptBin "pdlinux-shell" ''
    #!${pkgs.runtimeShell}
    exec ${run}/bin/pdlinux-run /bin/zsh -l "$@"
  '';
in
rec {
  bundle = pkgs.symlinkJoin {
    name = "pdlinux-bundle${suffix}";
    paths = [ pdlinux run shell ];
    postBuild = "ln -s ${systemTree} $out/share/pdlinux/root";
    meta.mainProgram = "pdlinux-shell";
  };

  # docker run -it pdlinux, or docker run pdlinux /bin/sw_vers
  docker-image = pkgs.dockerTools.streamLayeredImage {
    name = "pdlinux";
    inherit tag;
    contents = [ bundle ];
    extraCommands = "mkdir -p tmp root && chmod 1777 tmp";
    config = {
      # tini as pid 1: Linux drops signals sent to pid 1 that it has no handler for, kill -KILL $$ included.
      # -s keeps it quiet when docker run --init already put another init there
      Entrypoint = [ "${pkgs.tini}/bin/tini" "-s" "--" "${run}/bin/pdlinux-run" ];
      Cmd = [ "/bin/zsh" "-l" ];
      Env = [ "HOME=/root" "TERM=xterm-256color" "PDLINUX_CONTAINER=1" ];
      WorkingDir = "/root";
    };
  };
}
