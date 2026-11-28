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
          pd = pdOut.pd.x86_64;
          # the PureDarwin system tree the desktop runs on: a userland-only tree once PureDarwin exports one,
          # until then the Wayland image's tree
          systemTree = pd.pdlinux-system-tree or puredarwin.packages.${system}.image-wayland.systemTree;
          pdlinux = pkgs.callPackage ./nix/pdlinux.nix { src = ./src; };
          tests = pkgs.callPackage ./nix/tests.nix {
            src = ./tests;
            inherit (pd) darwinCrossToolchain nativeLd appleSdk libSystem corefoundation;
          };
          runners = import ./nix/runners.nix { inherit pkgs pdlinux tests systemTree; };
        in {
          packages = { default = pdlinux; inherit pdlinux tests; inherit (runners) textmate-app; };
          runners = removeAttrs runners [ "textmate-app" ];
        };
      all = lib.genAttrs systems perSystem;
    in {
      packages = lib.mapAttrs (_: s: s.packages) all;
      # nix run .#runners.textmate
      legacyPackages = lib.mapAttrs (_: s: { inherit (s) runners; }) all;
    };
}
