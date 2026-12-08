{
  description = "Relift - read-only deleted-file recovery tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        relift = pkgs.rustPlatform.buildRustPackage {
          pname = "relift";
          version = "1.0.0";
          # Build this flake's checkout. A submitted package must pin a vetted
          # revision and verified source hash instead.
          src = self;
          cargoLock.lockFile = ../../Cargo.lock;
          cargoBuildFlags = [ "--package" "relift-cli" ];
          cargoTestFlags = [ "--package" "relift-cli" ];
          doCheck = true;
        };
      in
      {
        packages.default = relift;
        checks.default = relift;
        devShells.default = pkgs.mkShell {
          inputsFrom = [ relift ];
        };
      }
    );
}
