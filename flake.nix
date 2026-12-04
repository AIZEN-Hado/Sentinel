{
  description = "Sentinel: lightweight, event-driven security toolkit for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.callPackage ./nix/package.nix { };
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
            # For ebpf/build.sh. The unwrapped clang, because the wrapper's
            # hardening flags break -target bpf.
            llvmPackages.clang-unwrapped
          ];
        };
      });

      nixosModules.default = import ./nix/module.nix;
    };
}
