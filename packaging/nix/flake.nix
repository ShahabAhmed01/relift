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
        relift = pkgs.rustPlatform.buildRustPackage rec {
          pname = "relift";
          version = "1.0.0";
          src = pkgs.fetchFromGitHub {
            owner = "ShahabAhmed01";
            repo = "relift";
            rev = "v${version}";
            sha256 = "37403a06ac73235308124fae3dcbffeab35806f937202ec2521d1ec4c2d7d395";
          };
          cargoLock.lockFile = ../../Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config pkgs.cmake ];
          buildInputs = [ pkgs.openssl pkgs.libiconv ];
          doCheck = true;
        };
      in
      {
        packages.default = relift;
        checks.default = relift;
        devShells.default = pkgs.mkShell {
          buildInputs = [ relift pkgs.openssl pkgs.libiconv pkgs.cmake pkgs.pkg-config ];
        };
      }
    );
}
