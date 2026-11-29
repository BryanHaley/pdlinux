# flake.nix - pdlinux: macOS and PureDarwin Mach-O programs on a Linux host
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
{
  inputs = {
    # the frameworks and the Darwin userland come from PureDarwin's staging repository, which is private,
    # so fetching it needs GitHub access over SSH. A local checkout works too:
    #   nix build --override-input puredarwin path:/path/to/PureDarwin
    puredarwin.url = "git+ssh://git@github.com/PureDarwin/PureDarwin-staging?ref=main&submodules=1";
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
          bundle = import ./nix/bundle.nix { inherit pkgs lib pdlinux systemTree; };
          # the same without the GUI stack, for command-line use
          bundleCli = import ./nix/bundle.nix { inherit pkgs lib pdlinux; systemTree = pd.pdlinux-system-tree-cli; suffix = "-cli"; tag = "cli"; };
          runners = import ./nix/runners.nix { inherit pkgs lib pd pdlinux tests systemTree arm64; };
        in {
          packages = { default = pdlinux; inherit pdlinux tests; pdlinux-bundle = bundle.bundle; inherit (bundle) docker-image;
            pdlinux-bundle-cli = bundleCli.bundle; docker-image-cli = bundleCli.docker-image; } // lib.optionalAttrs (runners ? textmate-app) { inherit (runners) textmate-app; };
          runners = removeAttrs runners [ "textmate-app" ];
        };
      all = lib.genAttrs systems perSystem;
    in {
      packages = lib.mapAttrs (_: s: s.packages) all;
      # nix run .#runners.textmate
      legacyPackages = lib.mapAttrs (_: s: { inherit (s) runners; }) all;
    };
}
