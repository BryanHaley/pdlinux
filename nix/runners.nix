# runners.nix - desktop, app and test runners for a Linux host
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
{ pkgs, pdlinux, tests, systemTree }:

let
  # picks the display: the session's own Wayland compositor when there is one, else the X display's own window
  # manager with PureDarwin's X11 backend (PD_X11=0 for sway in an X11 window instead), else a headless sway
  desktopEnv = root: ''
    root=${root}
    run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-desktop-$(id -u)}
    export PD_RUN=$run PD_ROOT=$root PD_OBJC_UNRECOGNIZED=continue PDLINUX=${pdlinux}/bin/pdlinux
    # the host programs the guest may run: TextMate's bundle commands are Ruby
    export PDLINUX_HOST_ALLOW="''${PDLINUX_HOST_ALLOW:-ruby}"
    desktop=${pdlinux}/share/pdlinux/desktop.sh
    if [ -z "''${WAYLAND_DISPLAY:-}" ]; then
      if [ -n "''${DISPLAY:-}" ] && [ "''${PD_X11:-1}" != 0 ]; then
        desktop=${pdlinux}/share/pdlinux/desktop-x11.sh
      else
        PD_SWAY=${pkgs.sway}/bin/sway
        export PD_SWAY
        if [ -n "''${DISPLAY:-}" ]; then export PD_BACKEND=x11; fi
      fi
    fi
    export HOME=/var/root
  '';

  # the official TextMate release, a macOS app (GPL-3.0), used as it is
  textmate-app = pkgs.stdenvNoCC.mkDerivation {
    pname = "textmate-app";
    version = "2.0.23";
    src = pkgs.fetchurl {
      url = "https://github.com/textmate/textmate/releases/download/v2.0.23/TextMate_2.0.23.tbz";
      hash = "sha256-+NupMyCb0BBwAoiSR0vwty82xnP3vLjaWXP5Pdw4dCA=";
    };
    sourceRoot = ".";
    dontFixup = true;
    installPhase = ''
      mkdir -p $out/default-bundles
      cp -r TextMate.app $out/
      # the bundles TextMate unpacks on first start, with the grammars; its own unpacking needs a tar the loader cannot run yet
      tar xjf TextMate.app/Contents/Resources/DefaultBundles.tbz -C $out/default-bundles --strip-components 1 --exclude '._*'
    '';
  };

  # TextMate's state in the guest home, which the loader keeps in the state directory
  textmatePrefs = newDocAtStartup: ''
    app=$run/pdlinux-state$HOME/Library
    mkdir -p "$app/Preferences" "$app/Application Support/TextMate"
    if [ ! -d "$app/Application Support/TextMate/Managed/Bundles" ]; then
      cp -r --no-preserve=mode ${textmate-app}/default-bundles "$app/Application Support/TextMate/Managed"
    fi
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' '<plist version="1.0"><dict>' \
      '<key>disableNewDocumentAtStartup</key><${if newDocAtStartup then "false" else "true"}/>' \
      '<key>disableNewDocumentAtReactivation</key><true/>' \
      '</dict></plist>' > "$app/Preferences/com.macromates.TextMate.plist"
  '';

  # the shell runner's root: the system tree with TextMate among the applications, so `open -a TextMate` finds it
  shellTree = pkgs.runCommand "pdlinux-shell-tree" { } ''
    mkdir -p $out/Applications
    for e in ${systemTree}/* ${systemTree}/.[!.]*; do
      [ -e "$e" ] || continue
      [ "$(basename "$e")" = Applications ] || ln -s "$e" "$out/$(basename "$e")"
    done
    for a in ${systemTree}/Applications/*; do ln -s "$a" "$out/Applications/$(basename "$a")"; done
    ln -s ${textmate-app}/TextMate.app $out/Applications/TextMate.app
  '';
in
{
  inherit textmate-app;

  # a macOS app on a Linux desktop: nix run .#runners.textmate
  textmate = pkgs.writeShellApplication {
    name = "pdlinux-textmate";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux pkgs.sway ];
    text = desktopEnv systemTree + textmatePrefs false + ''
      demo=$run/demo/hello.c
      mkdir -p "$run/demo"
      printf '%s\n' '#include <stdio.h>' "" '/* a macOS app on Linux */' 'int main(void)' '{' '    printf("hello from TextMate\n");' '    return 0;' '}' > "$demo"
      trap 'bash $desktop stop' EXIT
      trap 'exit 0' INT TERM
      bash "$desktop" start "$root"
      bash "$desktop" run ${textmate-app}/TextMate.app/Contents/MacOS/TextMate -NSOpen "$demo"
      echo "TextMate is running, Ctrl-C ends it"
      sleep infinity & wait
    '';
  };

  # a PureDarwin shell in the caller's terminal with the desktop behind it: nix run .#runners.shell
  shell = pkgs.writeShellApplication {
    name = "pdlinux-shell";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux pkgs.sway ];
    text = desktopEnv shellTree + ''
      export PDLINUX_LOG=$run/pdlinux.log PD_APP_LOG_DIR=$run
    '' + textmatePrefs true + ''
      trap 'bash $desktop stop' EXIT
      trap : INT
      bash "$desktop" start "$root"
      PWD=$(pwd) bash "$desktop" shell
    '';
  };

  # the Mach tests, each a Mach-O program run under pdlinux: nix run .#runners.tests
  tests = pkgs.writeShellApplication {
    name = "pdlinux-tests";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      root=${systemTree}
      run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-tests-$(id -u)}
      mkdir -p "$run"
      failed=0
      for t in ${tests}/usr/local/bin/*; do
        out=$(timeout 120 env -i PATH=/usr/bin:/bin HOME=/var/root TMPDIR=/tmp PDLINUX_ROOTLESS=1 PDLINUX_ROOT=$root \
          XDG_RUNTIME_DIR="$run" PDLINUX_STATE="$run/state" ${pdlinux}/bin/pdlinux "$t" 2>&1) && rc=0 || rc=$?
        echo "$(basename "$t") rc=$rc $(echo "$out" | tail -1 | cut -c1-90)"
        # hello_dyld returns 3 on purpose, to check an exit status passes through
        want=0
        [ "$(basename "$t")" != hello_dyld ] || want=3
        [ "$rc" = "$want" ] || failed=1
      done
      exit $failed
    '';
  };
}
