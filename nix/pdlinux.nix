# pdlinux.nix - the loader and machd, with desktop.sh to bring up a PureDarwin desktop on a system tree
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
{ lib, stdenv, glibc, src }:

stdenv.mkDerivation {
  pname = "pdlinux";
  version = "0.1";
  inherit src;
  # on an arm64 host it is a static, fixed-address program (the seccomp net names its code range) built with the
  # compat header that maps the x86 system call numbers the sources use
  nativeBuildInputs = lib.optionals stdenv.hostPlatform.isAarch64 [ glibc.static ];
  # the loader swaps the thread register under its own signal handlers, so no canary is read through it
  hardeningDisable = lib.optionals stdenv.hostPlatform.isAarch64 [ "stackprotector" ];
  buildPhase =
    if stdenv.hostPlatform.isAarch64
    then "gcc -O2 -pthread -static -no-pie -include compat_arm64.h -o pdlinux *.c"
    else "gcc -O2 -pthread -o pdlinux *.c";
  installPhase = ''
    install -Dm755 pdlinux $out/bin/pdlinux
    for s in desktop desktop-x11; do
      install -Dm755 $s.sh $out/share/pdlinux/$s.sh
      substituteInPlace $out/share/pdlinux/$s.sh --replace-fail '$(dirname "$0")/pdlinux' $out/bin/pdlinux
    done
  '';
}
