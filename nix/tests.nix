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

# pdlinux Mach tests, run under pdlinux: memory entries and port notifications
stdenv.mkDerivation {
  pname = "puredarwin-pdlinux-tests";
  version = "0.1";

  inherit src;
  dontUnpack = true;

  buildPhase = ''
    runHook preBuild
    CC=${darwinCrossToolchain}/bin/${targetTriple}-clang
    SDK=${appleSdk}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk
    for t in memobj_test notifytest; do
      $CC -isysroot $SDK -mmacosx-version-min=26.5 -O1 -Wall -I${libSystem}/usr/include \
        -fuse-ld=${nativeLd}/bin/ld -nostdlib \
        -Wl,-dylib_file,/usr/lib/system/libdyld.dylib:${libSystem}/usr/lib/system/libdyld.dylib \
        -Wl,-platform_version,macos,26.5,26.5 -L${libSystem}/usr/lib \
        $src/$t.c -lSystem -o $t
    done
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 memobj_test $out/usr/local/bin/memobj_test
    install -Dm755 notifytest $out/usr/local/bin/notifytest
    runHook postInstall
  '';

  dontFixup = true;

  meta.platforms = lib.platforms.unix;
}
