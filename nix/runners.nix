# runners.nix - desktop, app and test runners for a Linux host
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
{ pkgs, lib, pd, pdlinux, tests, systemTree, arm64 }:

let
  # picks the display: the session's own Wayland compositor when there is one, else the X display's own window
  # manager with PureDarwin's X11 backend (PD_X11=0 for sway in an X11 window instead), else a headless sway
  desktopEnv = root: ''
    root=${root}
    run=''${PD_RUN:-''${XDG_STATE_HOME:-$HOME/.local/state}/pdlinux/desktop}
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
    else
      # on a Wayland session the apps are its own windows, PDLINUX_DISPLAY=wayland-desktop brings MenuBar, Dock and Finder
      export PDLINUX_DISPLAY=''${PDLINUX_DISPLAY:-wayland-rootless}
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
  discordCommand = pkgs.writeText "pdlinux-discord-command" ''
    #!/bin/zsh
    if [ "''${PD_DISCORD_GPU:-0}" = 1 ]; then
      set -- --default-tile-width=2048 --default-tile-height=2048 "$@"
    else
      set -- --disable-gpu "$@"
    fi
    # the shell is the user's, in the user's session already. A root shell (PD_SHELL_USER=root) goes through one
    if [ "$(id -u)" = 0 ]; then
      export PDLINUX_GUEST_UID="$PD_DISCORD_UID" PDLINUX_GUEST_GID="$PD_DISCORD_GID"
      exec /usr/libexec/gui-session -u "$PD_DISCORD_UID" "$PD_DISCORD_EXEC" "$@"
    fi
    exec "$PD_DISCORD_EXEC" "$@"
  '';
  # a Mach-O program run under pdlinux on the system tree with an empty environment, in the run directory
  guest = root: extra: ''
    timeout 120 env -i PATH=/usr/bin:/bin HOME=/var/root TMPDIR=/tmp PDLINUX_ROOTLESS=1 PDLINUX_ROOT=${root} ${extra} \
      XDG_RUNTIME_DIR="$run" PDLINUX_STATE="$run/state" ${pdlinux}/bin/pdlinux'';

  # a desktop with nothing more started, for the arm64 runners
  desktop = pkgs.writeShellApplication {
    name = "pdlinux-desktop";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux pkgs.sway ];
    text = desktopEnv systemTree + ''
      export PDLINUX_LOG=$run/pdlinux.log PD_APP_LOG_DIR=$run
      trap 'bash $desktop stop' EXIT
      trap 'exit 0' INT TERM
      bash "$desktop" start "$root"
      echo "the desktop is running, Ctrl-C ends it"
      sleep infinity & wait
    '';
  };

  # the Vulkan clear and readback check, a Darwin program for the GPU runner
  vkclear = pkgs.runCommand "pdlinux-vkclear" { } ''
    SDK="${pd.appleSdk}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    mkdir -p $out/usr/local/bin
    ${pd.darwinCrossToolchain}/bin/x86_64-apple-darwin20.4-clang \
      -isysroot "$SDK" -mmacosx-version-min=26.5 -O2 -Wall \
      -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-stack-protector \
      -I${pd.libSystem}/usr/include -I${pkgs.vulkan-headers}/include \
      -fuse-ld=${pd.nativeLd}/bin/ld -nostdlib \
      -L${pd.libSystem}/usr/lib -L${pd.vulkanLoaderNox}/usr/lib \
      -Wl,-dylib_file,/usr/lib/system/libdyld.dylib:${pd.libSystem}/usr/lib/system/libdyld.dylib \
      -Wl,-platform_version,macos,26.5,26.5 \
      ${../tests/vkclear.c} -lvulkan -lSystem -o $out/usr/local/bin/vkclear
  '';
  gpuTree = pkgs.symlinkJoin { name = "pdlinux-gpu-tree"; paths = [ vkclear systemTree ]; };

  swiftTree = pkgs.symlinkJoin {
    name = "pdlinux-swift-test-tree";
    paths = [ pd.swiftTests pd.swiftSupplemental pd.swiftFoundation pd.swiftFoundationOverlay pd.swiftFrameworks pd.tzdata systemTree ];
  };
in
{
  inherit desktop;


  # a PureDarwin shell in the caller's terminal with the desktop behind it: nix run .#runners.shell
  shell = pkgs.writeShellApplication {
    name = "pdlinux-shell";
    runtimeInputs = [ pkgs.coreutils pkgs.gawk pkgs.util-linux pkgs.sway ];
    # on x86_64 with TextMate among the applications
    text = ''
      ulimit -c 0
      shellRoot=${if arm64 then systemTree else shellTree}
      discord=
    '' + lib.optionalString (!arm64) ''
      config=''${XDG_CONFIG_HOME:-$HOME/.config}/pdlinux
      discord=''${PD_DISCORD_APP:-$config/Discord.app}/Contents/MacOS/Discord
      shellRoot=''${PD_SHELL_ROOT:-$shellRoot}
      if [ -x "$discord" ]; then
        if [ -z "''${PD_SHELL_ROOT:-}" ] && [ -d "$config/shell-root" ]; then
          shellRoot=$(realpath "$config/shell-root")
        fi
        if [ ! -r "$shellRoot/System/Library/Frameworks/CloudKit.framework/Versions/A/CloudKit" ] ||
           [ ! -x "$shellRoot/usr/libexec/gui-session" ]; then
          echo "Discord needs a shell root with CloudKit and gui-session" >&2
          exit 1
        fi
        account=$(awk -F: '$3 == 501 { print $4 ":" $6; exit }' "$shellRoot/etc/passwd")
        guestHome=''${account#*:}
        case "$guestHome" in
          /Users/*) ;;
          *) echo "Discord needs a guest user with UID 501 and a home under /Users" >&2; exit 1 ;;
        esac
        export PD_DISCORD_UID=501 PD_DISCORD_GID=''${account%%:*}
        PD_DISCORD_EXEC="/Volumes/Linux$(realpath "$discord")"
        export PD_DISCORD_EXEC
        if [ -z "''${WAYLAND_DISPLAY:-}" ] && [ -z "''${XAUTHORITY:-}" ] && [ -r "$HOME/.Xauthority" ]; then
          export XAUTHORITY="$HOME/.Xauthority"
        fi
        export PD_RUN=''${PD_RUN:-''${XDG_STATE_HOME:-$HOME/.local/state}/pdlinux/discord-shell}
        export PD_SHELL_PATH=/var/db/pdlinux/bin
      else
        discord=
      fi
    '' + desktopEnv ''"$shellRoot"'' + ''
      export PDLINUX_LOG=$run/pdlinux.log PD_APP_LOG_DIR=$run
      if [ -n "$discord" ]; then
        available=$(df -Pk "$root" | awk 'END {print $4}')
        if [ "$available" -lt 15728640 ]; then
          echo "Discord needs at least 15 GiB of free space" >&2
          exit 1
        fi
        mkdir -p "$run"
        chmod 700 "$run"
        exec 9>"$run/session.lock"
        flock -n 9 || { echo "Discord shell is already running" >&2; exit 1; }
        if [ -e "$run/pids" ]; then
          echo "Previous session left $run/pids" >&2
          exit 1
        fi
        mkdir -p "$run/pdlinux-state$guestHome"
        install -Dm755 ${discordCommand} "$run/pdlinux-state/var/db/pdlinux/bin/discord"
        echo "Run discord at the guest prompt"
      fi
    '' + lib.optionalString (!arm64) ''
      if [ -z "$discord" ]; then
        ${textmatePrefs true}
      fi
    '' + ''
      trap 'bash "$desktop" stop 9>&-' EXIT
      trap : INT
      bash "$desktop" start "$root" 9>&-
      PWD=$(pwd) bash "$desktop" shell 9>&-
    '';
  };

  # coreaudiod's pipe output reaching PipeWire, headless: a private PipeWire with a null sink and no sound devices,
  # pcmplay plays a second of 440 Hz, pw-record takes the sink's monitor: nix run .#runners.audio
  audio = pkgs.writeShellApplication {
    name = "pdlinux-audio-test";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux pkgs.pipewire pkgs.wireplumber pkgs.bubblewrap pkgs.python3 ];
    text = ''
      run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-audio-$(id -u)}
      pw=$run/pipewire
      rm -rf "$pw"
      mkdir -p "$pw"
      export PD_RUN=$run PDLINUX=${pdlinux}/bin/pdlinux PDLINUX_DISPLAY=wayland-rootless
      unset DISPLAY WAYLAND_DISPLAY PIPEWIRE_REMOTE
      export PD_ROOT=${systemTree}
      export PDLINUX_AUDIO_PLAYER="pw-cat --playback --raw --target pdsink --format f32 --rate 48000 --channels 2 -"
      desktop=${pdlinux}/share/pdlinux/desktop.sh
      # the host's sound devices stay out of this PipeWire, and its saved volumes and settings too
      export XDG_STATE_HOME=$pw/state XDG_CONFIG_HOME=$pw/config
      XDG_RUNTIME_DIR=$pw bwrap --dev-bind / / --tmpfs /dev/snd pipewire > "$pw/pipewire.log" 2>&1 &
      pwpid=$!
      sleep 1
      XDG_RUNTIME_DIR=$pw bwrap --dev-bind / / --tmpfs /dev/snd wireplumber > "$pw/wireplumber.log" 2>&1 &
      wppid=$!
      sleep 2
      export XDG_RUNTIME_DIR=$pw
      pw-cli create-node adapter '{ factory.name=support.null-audio-sink node.name=pdsink media.class=Audio/Sink audio.position=[FL FR] object.linger=true }' > /dev/null
      pw-record --target pdsink -P '{ stream.capture.sink=true }' --format f32 --rate 48000 --channels 2 "$pw/rec.wav" &
      recpid=$!
      python3 -c 'import math, struct, sys; sys.stdout.buffer.write(b"".join(struct.pack("<hh", s, s) for s in (int(12000 * math.sin(2 * math.pi * 440 * i / 48000)) for i in range(48000))))' > "$run/tone.pcm"
      trap 'bash $desktop stop; kill $recpid $wppid $pwpid 2> /dev/null || :' EXIT
      bash "$desktop" start "$PD_ROOT" > "$run/start.log" 2>&1
      bash "$desktop" shell -c "pcmplay /Volumes/Linux$run/tone.pcm"
      sleep 1
      kill $recpid
      sleep 1
      python3 -c '
      import struct, sys
      d = open(sys.argv[1], "rb").read()
      d = d[d.find(b"data") + 8:]
      v = struct.unpack("<%df" % (len(d) // 4), d[:len(d) // 4 * 4])
      loud = sum(1 for x in v if abs(x) > 0.1)
      print("recorded %d frames, peak %.3f, %d loud samples" % (len(v) // 2, max(map(abs, v), default=0), loud))
      sys.exit(0 if loud > 48000 else 1)' "$pw/rec.wav"
    '';
  };

  # desktop.sh stop ends everything of a run, quickly: stand-ins for launchd, a daemon it started whose environment has neither the
  # run directory nor anything but its pid 1, and a program of the run, beside two bystanders; no guest tree, nothing of the host's
  stop = pkgs.writeShellApplication {
    name = "pdlinux-stop-test";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux pkgs.gnugrep ];
    text = ''
      ulimit -c 0
      failed=0
      for script in desktop desktop-x11; do
        run=$(mktemp -d)
        export PD_RUN=$run PDLINUX=/nonexistent DISPLAY=:99
        sh -c 'export PDLINUX_PID1=$$; exec setsid sleep 300' &
        pid1=$!
        env -i PDLINUX_PID1=$pid1 setsid sleep 301 &
        daemon=$!
        env -i XDG_RUNTIME_DIR="$run" setsid sleep 302 &
        member=$!
        env -i XDG_RUNTIME_DIR=/nonexistent setsid sleep 303 &
        other=$!
        env -i PDLINUX_PID1=1 setsid sleep 304 &
        other2=$!
        echo "$pid1" > "$run/pids"
        sleep 1
        start=$(date +%s%N)
        bash ${pdlinux}/share/pdlinux/$script.sh stop
        took=$(( ($(date +%s%N) - start) / 1000000 ))
        for p in $pid1 $daemon $member; do
          wait "$p" 2> /dev/null && rc=0 || rc=$?
          [ "$rc" = 137 ] || { echo "$script: $p survived stop"; failed=1; }
        done
        for p in $other $other2; do
          if kill -0 "$p" 2> /dev/null; then kill "$p"; else echo "$script: stop killed bystander $p"; failed=1; fi
        done
        [ ! -e "$run/pids" ] || { echo "$script: pids left"; failed=1; }
        [ "$took" -lt 3000 ] || { echo "$script: stop too slow"; failed=1; }
        echo "$script: stop took $took ms"
        rmdir "$run" 2> /dev/null || true
      done
      exit $failed
    '';
  };

  # the Mach tests, each a Mach-O program run under pdlinux: nix run .#runners.tests
  tests = pkgs.writeShellApplication {
    name = "pdlinux-tests";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-tests-$(id -u)}
      mkdir -p "$run"
      failed=0
      for t in ${tests}/usr/local/bin/*; do
        # the root_ tests run on a root of their own, below
        case $(basename "$t") in root_*) continue ;; esac
        out=$(${guest systemTree ""} "$t" 2>&1) && rc=0 || rc=$?
        echo "$(basename "$t") rc=$rc $(echo "$out" | tail -1 | cut -c1-90)"
        # hello_dyld returns 3 on purpose, to check an exit status passes through
        want=0
        [ "$(basename "$t")" != hello_dyld ] || want=3
        [ "$rc" = "$want" ] || failed=1
      done
      # links in the root stay inside it: the system tree with an /etc of its own, whose links point at host files
      esc=$run/escape-root
      rm -rf "$esc"
      mkdir -p "$esc/etc"
      for e in ${systemTree}/*; do
        [ "$(basename "$e")" = etc ] || ln -s "$e" "$esc/$(basename "$e")"
      done
      echo "pdlinux root passwd" > "$esc/etc/passwd"
      ln -s /etc/passwd "$esc/etc/abs-link"
      ln -s ../../../../etc/passwd "$esc/etc/up-link"
      ln -s / "$esc/etc/dir-link"
      ln -s /etc/shadow "$esc/etc/shadow-link"
      out=$(${guest "\"$esc\"" ""} ${tests}/usr/local/bin/root_escape 2>&1) && rc=0 || rc=$?
      echo "root_escape rc=$rc $(echo "$out" | tail -1 | cut -c1-90)"
      [ "$rc" = 0 ] || { echo "$out"; failed=1; }
      exit $failed
    '';
  };
}
// lib.optionalAttrs (!arm64) {
  # TextMate is an x86_64 app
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

  # the host GPU under pdlinux: vulkaninfo, eglinfo and a Vulkan clear check through the host's render node
  gpu = pkgs.writeShellApplication {
    name = "pdlinux-gpu";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-gpu-$(id -u)}
      mkdir -p "$run"
      if ! ls /dev/dri/renderD* > /dev/null 2>&1; then echo "no render node in /dev/dri"; exit 1; fi
      for cmd in "${gpuTree}/usr/bin/vulkaninfo --summary" "${gpuTree}/usr/bin/eglinfo -B" "${vkclear}/usr/local/bin/vkclear"; do
        echo "== $cmd"
        # shellcheck disable=SC2086
        ${guest gpuTree ""} $cmd 2>&1 | grep -v '^WARNING\|^VK_' || true
      done
    '';
  };

  # the Swift smoke programs on the tree with the Swift modules
  swift = pkgs.writeShellApplication {
    name = "pdlinux-swift-tests";
    runtimeInputs = [ pkgs.coreutils pkgs.sway ];
    text = ''
      run=''${PD_RUN:-''${XDG_RUNTIME_DIR:-/tmp}/pdlinux-swift-$(id -u)}
      mkdir -p "$run" "$run/state/var/db/timezone"
      # CoreFoundation reads the tz database from /var/db/timezone, which pdlinux keeps in the state directory
      ln -sfn ${pd.tzdata}/var/db/timezone/zoneinfo "$run/state/var/db/timezone/zoneinfo"
      failed=0
      # a private headless compositor for the AppKit program, in the run directory, never the user's display
      rm -f "$run"/wayland-1 "$run"/wayland-1.lock
      XDG_RUNTIME_DIR="$run" WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 sway -c /dev/null > "$run/sway.log" 2>&1 &
      sway_pid=$!
      trap 'kill $sway_pid 2> /dev/null || true' EXIT
      for _ in $(seq 50); do [ -S "$run/wayland-1" ] && break; sleep 0.2; done
      for t in ${pd.swiftTests}/usr/local/bin/*; do
        echo "== $(basename "$t")"
        out=$(${guest swiftTree "WAYLAND_DISPLAY=wayland-1"} "$t" 2>&1) || failed=1
        echo "$out"
        case $out in *DONE*) ;; *) failed=1 ;; esac
      done
      exit $failed
    '';
  };
}
