{ lib, rustPlatform }:

rustPlatform.buildRustPackage {
  pname = "relift";
  version = "1.0.0";

  # Evaluate from a Relift checkout, for example:
  #   nix-build -E 'with import <nixpkgs> {}; callPackage ./packaging/nix {}'
  #
  # Release packaging must pin a vetted revision and verified source hash
  # instead of using an unverified placeholder.
  src = lib.cleanSourceWith {
    src = ../..;
    filter = path: _type:
      let name = baseNameOf path;
      in !builtins.elem name [ "target" "book" "node_modules" ".git" ];
  };

  cargoLock.lockFile = ../../Cargo.lock;
  cargoBuildFlags = [ "--package" "relift-cli" ];
  cargoTestFlags = [ "--package" "relift-cli" ];
  doCheck = true;

  meta = with lib; {
    homepage = "https://github.com/ShahabAhmed01/relift";
    description = "Free, read-only deleted-file recovery tool";
    license = licenses.gpl3OrLater;
    mainProgram = "relift";
    platforms = platforms.linux ++ platforms.darwin;
  };
}
