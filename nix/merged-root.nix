# merged-root.nix - one guest root over several tree tiers, each its own store path
# Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
{ runCommand, name, parts }:

# directories are made here, links are copied as they are so relative ones resolve across tiers, files link to their tier
runCommand name { } ''
  mkdir -p $out
  for t in ${toString parts}; do
    (cd $t && find . -type d -print0 | (cd $out && xargs -0 mkdir -p))
    (cd $t && find . -type l -print0 | xargs -0 -r cp -P --parents -t $out)
    (cd $t && find . -type f -print0) | while IFS= read -r -d "" f; do ln -s "$t/''${f#./}" "$out/$f"; done
  done
''
