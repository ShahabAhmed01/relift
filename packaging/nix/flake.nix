{
  description = "Relift - read-only deleted-file recovery tool",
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
            sha256 = "PLACEHOLDER_SHA256";
          };
          cargoHash = "PLACEHOLDER_CARGO_HASH";
          nativeBuildInputs = [ pkgs.openssl pkgs.libiconv pkgs.cmake pkgs.pkg-config ];
          doCheck = true;
          postInstall = ''
            mkdir -p $out/bin
            cp target/release/relift $out/bin/relift
          '';
        };
      in
      {
        packages.${pname} = relift;
        defaultPackage = relift;
        checks.${pname} = relift;
        devShells.default = pkgs.mkShell {
          buildInputs = [ relift pkgs.openssl pkgs.libiconv pkgs.cmake pkgs.pkg-config ];
        };
      }
    );
}
