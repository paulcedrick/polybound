// Prints the Homebrew formula for the version in Cargo.toml.
//
// Usage: node packaging/homebrew/render.mjs <SHA256SUMS>
import fs from "node:fs";
import path from "node:path";

const root = path.join(import.meta.dirname, "../..");
const version = fs
  .readFileSync(path.join(root, "Cargo.toml"), "utf8")
  .match(/^version = "(.+)"$/m)[1];

const sums = new Map(
  fs
    .readFileSync(process.argv[2], "utf8")
    .trim()
    .split("\n")
    .map((line) => line.split(/\s+\*?/).reverse()),
);

function source(target) {
  const archive = `polybound-${target}.tar.gz`;
  if (!sums.has(archive)) throw new Error(`no checksum for ${archive}`);
  return `url "https://github.com/paulcedrick/polybound/releases/download/v${version}/${archive}"
      sha256 "${sums.get(archive)}"`;
}

process.stdout.write(`class Polybound < Formula
  desc "Polyglot architecture boundaries, inline AST rules, and AI agent unification"
  homepage "https://github.com/paulcedrick/polybound"
  version "${version}"
  license "MIT"

  on_macos do
    on_arm do
      ${source("aarch64-apple-darwin")}
    end
    on_intel do
      ${source("x86_64-apple-darwin")}
    end
  end

  on_linux do
    on_arm do
      ${source("aarch64-unknown-linux-musl")}
    end
    on_intel do
      ${source("x86_64-unknown-linux-musl")}
    end
  end

  def install
    bin.install "polybound"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/polybound --version")
    system bin/"polybound", "init"
    assert_path_exists testpath/"polybound.yaml"
  end
end
`);
