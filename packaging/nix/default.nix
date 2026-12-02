{ stdenv, fetchFromGitHub, cargo, rustc, openssl, libiconv, cmake, pkg-config }:

stdenv.mkDerivation rec {
  pname = "relift"
  version = "1.0.0"

  src = fetchFromGitHub {
    owner = "ShahabAhmed01";
    repo = "relift";
    rev = "v${version}";
    sha256 = "PLACEHOLDER_SHA256";
  };

  nativeBuildInputs = [ cargo rustc openssl libiconv cmake pkg-config ];

  buildPhase = ''
    cargo build --release --workspace -p relift-cli
  '';

  installPhase = ''
    mkdir -p $out/bin
    cp target/release/relift $out/bin/relift
  '';

  checkPhase = ''
    cargo test --workspace --locked
  '';

  meta = with stdenv.lib; {
    homepage = "https://github.com/ShahabAhmed01/relift";
    description = "Free, read-only deleted-file recovery tool";
    license = licenses.gpl3OrLater;
    maintainers = [ maintainers.shahabahmed01 ];
    platforms = platforms.linux;
  };
}
