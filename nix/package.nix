{ lib, rustPlatform }:

let
  cargo = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = cargo.package.name;
  version = cargo.package.version;

  # Only what the build needs, so README or site edits do not trigger a rebuild.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../ebpf/connect.bpf.o
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  meta = {
    description = cargo.package.description;
    license = lib.licenses.mit;
    mainProgram = "sentinel";
    platforms = lib.platforms.linux;
  };
}
