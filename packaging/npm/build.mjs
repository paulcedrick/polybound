// Turns the release archives into npm tarballs: one package per platform holding the
// binary, plus `polybound`, which depends on all of them and runs the one npm installed.
//
// Usage: node packaging/npm/build.mjs <dir with release archives> <output dir>
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PLATFORMS = [
  { target: "aarch64-apple-darwin", os: "darwin", cpu: "arm64" },
  { target: "x86_64-apple-darwin", os: "darwin", cpu: "x64" },
  { target: "aarch64-unknown-linux-musl", os: "linux", cpu: "arm64" },
  { target: "x86_64-unknown-linux-musl", os: "linux", cpu: "x64" },
  { target: "x86_64-pc-windows-msvc", os: "win32", cpu: "x64" },
];

const [archiveDir, outDir] = process.argv.slice(2);
if (!archiveDir || !outDir) {
  console.error("usage: build.mjs <archive dir> <output dir>");
  process.exit(1);
}

const here = import.meta.dirname;
const root = path.join(here, "../..");
const version = fs
  .readFileSync(path.join(root, "Cargo.toml"), "utf8")
  .match(/^version = "(.+)"$/m)[1];

const shared = {
  version,
  license: "MIT",
  repository: { type: "git", url: "git+https://github.com/paulcedrick/polybound.git" },
  homepage: "https://github.com/paulcedrick/polybound",
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), "polybound-npm-"));
fs.mkdirSync(outDir, { recursive: true });
const published = [];

function pack(manifest, addFiles) {
  const dir = path.join(work, manifest.name);
  fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
  fs.copyFileSync(path.join(root, "LICENSE"), path.join(dir, "LICENSE"));
  addFiles(dir);
  execFileSync("npm", ["pack", "--silent", "--pack-destination", path.resolve(outDir)], { cwd: dir });
  const tarball = `${manifest.name.replace("@", "").replace("/", "-")}-${version}.tgz`;
  fs.accessSync(path.join(outDir, tarball));
  published.push(`${manifest.name}@${version} ${tarball}`);
}

for (const platform of PLATFORMS) {
  const archive = `polybound-${platform.target}`;
  execFileSync("tar", ["-xzf", path.resolve(archiveDir, `${archive}.tar.gz`), "-C", work]);
  platform.package = `@paulcedrick/polybound-${platform.os}-${platform.cpu}`;
  pack(
    {
      name: platform.package,
      description: `The ${platform.os} ${platform.cpu} binary for polybound`,
      ...shared,
      os: [platform.os],
      cpu: [platform.cpu],
      files: ["bin"],
    },
    (dir) => {
      const binary = platform.os === "win32" ? "polybound.exe" : "polybound";
      fs.copyFileSync(path.join(work, archive, binary), path.join(dir, "bin", binary));
      fs.chmodSync(path.join(dir, "bin", binary), 0o755);
    },
  );
}

pack(
  {
    name: "polybound",
    description:
      "Polyglot architecture boundaries, inline AST rules, and AI agent unification (CLI + MCP)",
    keywords: ["architecture", "linter", "boundaries", "tree-sitter", "mcp"],
    ...shared,
    bin: { polybound: "bin/polybound.js" },
    files: ["bin"],
    engines: { node: ">=18" },
    optionalDependencies: Object.fromEntries(PLATFORMS.map((p) => [p.package, version])),
  },
  (dir) => {
    fs.copyFileSync(path.join(here, "polybound.js"), path.join(dir, "bin/polybound.js"));
    fs.copyFileSync(path.join(root, "README.md"), path.join(dir, "README.md"));
  },
);

fs.writeFileSync(path.join(outDir, "publish-order.txt"), published.join("\n") + "\n");
fs.rmSync(work, { recursive: true });
console.log(published.join("\n"));
