# bundle.nix - pdlinux as an end-user install and as an OCI image
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
{ pkgs, lib, pdlinux, systemTree, suffix ? "", tag ? "latest" }:

let
  # pdlinux-run [program [args]]: a Mach-O program on the system tree, zsh when none is given. A bare name is
  # looked up in the tree's bin directories, an absolute path in the tree first and then on the host
  run = pkgs.writeScriptBin "pdlinux-run" ''
    #!${pkgs.runtimeShell}
    set -eu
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
    # the host's cwd is on the Linux volume for the guest
    exec ${pkgs.coreutils}/bin/env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/var/root USER=root LOGNAME=root SHELL=/bin/zsh \
      TERM="''${TERM:-xterm-256color}" LANG=en_US.UTF-8 TMPDIR=/tmp PWD="/Volumes/Linux$PWD" \
      PDLINUX_ROOTLESS=1 PDLINUX_ROOT="$root" XDG_RUNTIME_DIR="$run" PDLINUX_STATE="$run/state" \
      ''${PDLINUX_LOG:+PDLINUX_LOG="$PDLINUX_LOG"} \
      ${pdlinux}/bin/pdlinux "$prog" "$@"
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
      Entrypoint = [ "${run}/bin/pdlinux-run" ];
      Cmd = [ "/bin/zsh" "-l" ];
      Env = [ "HOME=/root" "TERM=xterm-256color" ];
      WorkingDir = "/root";
    };
  };
}
