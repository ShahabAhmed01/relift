class Relift < Formula
  desc "Free, open-source data recovery for Windows, macOS, and Linux"
  homepage "https://github.com/ShahabAhmed01/relift"
  url "https://github.com/ShahabAhmed01/relift/archive/refs/tags/v1.1.0.tar.gz"
  # TODO: fill in the real SHA-256 of the v1.1.0 source tarball at release time.
  sha256 "SKIP"
  license "GPL-3.0-or-later"
  head "https://github.com/ShahabAhmed01/relift.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/relift-cli")
  end

  test do
    assert_match "relift 1.1.0", shell_output("#{bin}/relift --version")
    assert_match "devices", shell_output("#{bin}/relift --help")
  end
end
