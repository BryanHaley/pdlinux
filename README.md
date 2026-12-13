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

The flake takes PureDarwin from its public repository on GitHub, submodules
included:

    nix build .#pdlinux

To build against a local checkout:

    nix build --override-input puredarwin path:/path/to/PureDarwin .#pdlinux

`flake.lock` pins the PureDarwin revision this was last built against.

## Running

    nix run .#runners.textmate
    nix run .#runners.shell
    nix run .#runners.tests

The x86_64 runners also include `gpu` (vulkaninfo, eglinfo and a Vulkan clear
check through the host's render node) and `swift` (PureDarwin's Swift smoke
programs). On an arm64 host the guest is arm64 too, and the runners are
`desktop`, `shell` and `tests`.

The runners use your Wayland session if there is one, otherwise your X
display, and fall back to a headless sway of their own. Set `PD_RUN` to pick
the directory that holds the desktop's sockets, logs and guest state.

On a Wayland session each app window is an ordinary window of your compositor,
with its menus in a strip inside the window and the compositor's own title bar
when it offers one. Set `PDLINUX_DISPLAY=wayland-desktop` to bring up
PureDarwin's menu bar, Dock and Finder there as well.

### Audio

The desktop runners play PureDarwin's sound on the host. coreaudiod mixes
into a FIFO in the guest's `/var/db`, and a host player reads the other end:
`pw-cat` when PipeWire is there, else PulseAudio's `pacat`. Set
`PDLINUX_AUDIO_PLAYER` to another command that reads 48 kHz stereo float on
its stdin, or `PDLINUX_AUDIO=0` to leave audio out. `nix run .#runners.audio`
checks the whole path headless, on a private PipeWire with a null sink.

## Install

`pdlinux-bundle` is the loader, machd and the PureDarwin system tree together,
with two commands in its `bin`. Build it to a fixed place and put that on your
PATH. Building again updates it in place:

    nix build .#pdlinux-bundle -o ~/.local/share/pdlinux
    export PATH="$HOME/.local/share/pdlinux/bin:$PATH"
    pdlinux-shell
    pdlinux-run sw_vers
    pdlinux-run ./some-macos-tool --help

`pdlinux-run` looks a bare name up in the tree's bin directories, and tries an
absolute path in the tree before the host. With no program it starts zsh.
Guest state goes under `$XDG_RUNTIME_DIR/pdlinux`, or
`~/.local/state/pdlinux` when there's no runtime directory. You don't need to
set anything, but `PDLINUX_ROOT` and `PD_RUN` still override the tree and the
state directory. `nix run .#pdlinux-bundle` drops you straight into the shell.
Don't use `nix profile install` for it, which hasn't been reliable, and don't
run any of this with `sudo`.

### Sandbox

    pdlinux-run --sandbox /bin/zsh -l
    pdlinux-run --sandbox-dbus some-tool

`--sandbox` runs the program in user and mount namespaces of its own. It sees
the system tree under a writable layer at its root, your home at
`/Users/<login>`, and private `/tmp`, `/dev/shm` and runtime directories. Of
the host it sees only the read-only Nix store, so `/Volumes/Linux` is the
sandbox's own top. The writable layer is thrown away when the program exits,
unless `PDLINUX_SANDBOX_UPPER` names a directory to keep it in.
`--sandbox-dbus` also passes the host's session bus in, and a Wayland socket
goes in whenever there is one. Where unprivileged user namespaces are missing,
as under Docker's default profile, pdlinux-run says so and runs the program
without the sandbox.

## Docker

The image is built as a stream, so it never lands in the Nix store as a tarball:

    nix build .#docker-image && ./result | docker load
    docker run -it pdlinux
    docker run pdlinux /bin/sw_vers
    docker run -v ~/macos-bin:/mac:ro pdlinux /mac/ls -la /

There are three tags, each built from its own attribute, and each one adds to
the one before it. The system tree is split into a store path per tier, so the
bigger images reuse the smaller ones' layers and pulling `cli` after `base`
only fetches what `cli` adds.

| Tag | Attribute | What's in it | Download (gzip) | Unpacked | Extra download over the smaller tag |
|---|---|---|---|---|---|
| `base` | `docker-image-base` | dyld, libSystem, zsh, bash and the command-line tools that only need libSystem and a few plain libraries | 114 MB | 364 MB | |
| `cli` | `docker-image-cli` | `base` plus CoreFoundation, Foundation and the other non-GUI frameworks, and the tools that use them | 233 MB | 750 MB | 119 MB |
| `latest` | `docker-image` | `cli` plus the GUI frameworks, Mesa, the desktop and its apps | 349 MB | 1139 MB | 116 MB |

The download sizes are the gzipped layers, which is what a registry would serve.
`pdlinux-bundle-base` and `pdlinux-bundle-cli` are the matching bundles, built
the same way as `pdlinux-bundle` above.

The entrypoint is `pdlinux-run` and the default command is a login zsh. It runs
under Docker's default seccomp profile with no extra flags, and as a non-root
`--user` or with `--read-only --tmpfs /tmp`. Mach memory entries live in
`/dev/shm`, so give GUI-heavy work a bigger `--shm-size` than the 64M default.

## Licence

MPL-2.0 OR BSD-2-Clause OR Apache-2.0, see LICENSE and NOTICE.
