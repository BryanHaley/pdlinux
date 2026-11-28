# pdlinux

pdlinux runs PureDarwin and macOS Mach-O programs on a Linux host. The loader
maps the program, sets up the stack and commpage the way the macOS kernel would,
and translates Darwin system calls to Linux ones. machd is the Mach IPC broker
every pdlinux process talks to, so ports, rights and messages behave the way
they do under XNU. Programs start through PureDarwin's dyld (NeoDarwin's
dyld4linux) and use the PureDarwin frameworks, so GUI apps get a real desktop
on a Wayland compositor or an X display.

This repository holds the Linux side: the loader and machd in `src`, the
desktop scripts, the runners, the Mach tests in `tests` and the Nix build.
The frameworks and the rest of the Darwin userland live in PureDarwin, which
the flake takes as an input.

## Building

PureDarwin's main branch isn't public yet, so for now you need a local
checkout and have to point the flake at it:

    nix build --override-input puredarwin path:/path/to/PureDarwin .#pdlinux

Later this will also work with a private mirror's URL in place of the path.
`flake.lock` pins the PureDarwin revision this was last built against.

## Running

    nix run --override-input puredarwin path:/path/to/PureDarwin .#runners.textmate
    nix run --override-input puredarwin path:/path/to/PureDarwin .#runners.shell
    nix run --override-input puredarwin path:/path/to/PureDarwin .#runners.tests

The x86_64 runners also include `gpu` (vulkaninfo, eglinfo and a Vulkan clear
check through the host's render node) and `swift` (PureDarwin's Swift smoke
programs). On an arm64 host the guest is arm64 too, and the runners are
`desktop`, `shell` and `tests`.

The runners use your Wayland session if there is one, otherwise your X
display, and fall back to a headless sway of their own. Set `PD_RUN` to pick
the directory that holds the desktop's sockets, logs and guest state.

## Licence

MPL-2.0 OR BSD-2-Clause, see LICENSE and NOTICE.
