{ stdenv
, lib
, darwinCrossToolchain
, nativeLd
, appleSdk
, libSystem
, corefoundation
, src
, targetTriple ? "x86_64-apple-darwin20.4"
}:

# pdlinux Mach tests, run under pdlinux: memory entries, port notifications and edge cases, and on arm64 the
# loader, signal, page and thread checks as well
let
  arm64 = lib.hasPrefix "arm64" targetTriple;
  # freestanding programs that make their own system calls
  statics = lib.optionals arm64 [ "hello_a64" "hello_jit_a64" "hello_page_a64" ];
  # the arm64e one has pointer authentication instructions of its own
  staticsE = lib.optionals arm64 [ "hello_pac_a64" ];
  dynamics = [ "memobj_test" "memobj_stress" "kqueue_race" "notifytest" "ipcedge" "syscalledge" "taskports" "root_escape" "sandbox_test" "sigaltnest" "rwstress" "lockstress" "tsdstress" "workloop" ] ++ lib.optionals arm64 [
    "hello_dyld" "hello_threads" "hello_cond" "hello_dispatch" "hello_timer" "hello_ipc"
    "hello_pthread_exit" "hello_ucontext" "condstress"
  ];
in
stdenv.mkDerivation {
  pname = "puredarwin-pdlinux-tests";
  version = "0.1";

  inherit src;
  dontUnpack = true;

  buildPhase = ''
    runHook preBuild
    CC=${darwinCrossToolchain}/bin/${targetTriple}-clang
    SDK=${appleSdk}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
    for t in ${toString dynamics}; do
      $CC -isysroot $SDK -mmacosx-version-min=26.5 -O1 -Wall -I${libSystem}/usr/include \
        -fuse-ld=${nativeLd}/bin/ld -nostdlib \
        -Wl,-dylib_file,/usr/lib/system/libdyld.dylib:${libSystem}/usr/lib/system/libdyld.dylib \
        -Wl,-platform_version,macos,26.5,26.5 -L${libSystem}/usr/lib \
        $src/$t.c -lSystem -o $t
    done
    static() { # name, extra flags
      $CC -isysroot $SDK -O1 -ffreestanding -fno-builtin -fno-stack-protector -fuse-ld=${nativeLd}/bin/ld \
        -nostdlib -static -Wl,-e,_start -Wl,-platform_version,macos,26.5,26.5 $2 $src/$1.c -o $1
    }
    for t in ${toString statics}; do static $t; done
    for t in ${toString staticsE}; do static $t "-arch arm64e"; done
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    for t in ${toString (dynamics ++ statics ++ staticsE)}; do
      install -Dm755 $t $out/usr/local/bin/$t
    done
    runHook postInstall
  '';

  dontFixup = true;

  meta.platforms = lib.platforms.unix;
}
