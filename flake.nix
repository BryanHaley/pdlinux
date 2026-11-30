# flake.nix - pdlinux: macOS and PureDarwin Mach-O programs on a Linux host
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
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
          # the images and bundles: base runs command-line programs on libSystem, cli adds the frameworks, the full one
          # the desktop. Each tier of the tree is its own store path, so the larger images reuse the smaller ones' layers
          tiers = pd.pdlinux-tree-tiers;
          mkBundle = suffix: tag: parts: import ./nix/bundle.nix {
            inherit pkgs lib pdlinux suffix tag;
            systemTree = pkgs.callPackage ./nix/merged-root.nix { name = "pdlinux-root" + suffix; inherit parts; };
          };
          bundle = mkBundle "" "latest" [ tiers.base tiers.cli tiers.gui ];
          bundleCli = mkBundle "-cli" "cli" [ tiers.base tiers.cli ];
          bundleBase = mkBundle "-base" "base" [ tiers.base ];
          runners = import ./nix/runners.nix { inherit pkgs lib pd pdlinux tests systemTree arm64; };
        in {
          packages = { default = pdlinux; inherit pdlinux tests; pdlinux-bundle = bundle.bundle; inherit (bundle) docker-image;
            pdlinux-bundle-cli = bundleCli.bundle; docker-image-cli = bundleCli.docker-image;
            pdlinux-bundle-base = bundleBase.bundle; docker-image-base = bundleBase.docker-image; } // lib.optionalAttrs (runners ? textmate-app) { inherit (runners) textmate-app; };
          runners = removeAttrs runners [ "textmate-app" ];
        };
      all = lib.genAttrs systems perSystem;
    in {
      packages = lib.mapAttrs (_: s: s.packages) all;
      # nix run .#runners.textmate
      legacyPackages = lib.mapAttrs (_: s: { inherit (s) runners; }) all;
    };
}
