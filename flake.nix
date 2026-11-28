# flake.nix - pdlinux: macOS and PureDarwin Mach-O programs on a Linux host
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
{
  inputs = {
    # the frameworks and the Darwin userland come from PureDarwin. Its main branch isn't on GitHub yet, so building
    # currently needs a local checkout:
    #   nix build --override-input puredarwin path:/home/vali/development/darwin/PureDarwin
    # (or a private mirror's URL later). The lock pins the PureDarwin rev this was built against.
    puredarwin.url = "github:PureDarwin/PureDarwin";
    nixpkgs.follows = "puredarwin/nixpkgs";
  };

  outputs = { self, nixpkgs, puredarwin }:
    let
      lib = nixpkgs.lib;
      systems = [ "x86_64-linux" "aarch64-linux" ];
      perSystem = system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pdOut = puredarwin.legacyPackages.${system};
          # the guest's architecture is the host's: x86_64 Mach-O on an x86_64 host, arm64 on an arm64 one
          arm64 = pkgs.stdenv.hostPlatform.isAarch64;
          pd = if arm64 then pdOut.pd.arm64 else pdOut.pd.x86_64;
          # the userland-only PureDarwin tree the desktop runs on
          systemTree = pd.pdlinux-system-tree;
          pdlinux = pkgs.callPackage ./nix/pdlinux.nix { src = ./src; };
          tests = pkgs.callPackage ./nix/tests.nix ({
            src = ./tests;
            inherit (pd) darwinCrossToolchain nativeLd appleSdk libSystem corefoundation;
          } // lib.optionalAttrs arm64 { inherit (pd) targetTriple; });
          runners = import ./nix/runners.nix { inherit pkgs lib pd pdlinux tests systemTree arm64; };
        in {
          packages = { default = pdlinux; inherit pdlinux tests; } // lib.optionalAttrs (runners ? textmate-app) { inherit (runners) textmate-app; };
          runners = removeAttrs runners [ "textmate-app" ];
        };
      all = lib.genAttrs systems perSystem;
    in {
      packages = lib.mapAttrs (_: s: s.packages) all;
      # nix run .#runners.textmate
      legacyPackages = lib.mapAttrs (_: s: { inherit (s) runners; }) all;
    };
}
