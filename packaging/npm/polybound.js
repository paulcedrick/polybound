#!/usr/bin/env node
// Runs the native polybound binary that npm installed for this platform.
const { spawn } = require("node:child_process");

const platformPackage = `@paulcedrick/polybound-${process.platform}-${process.arch}`;
const binary = process.platform === "win32" ? "polybound.exe" : "polybound";

let binaryPath;
try {
  binaryPath = require.resolve(`${platformPackage}/bin/${binary}`);
} catch {
  console.error(
    `polybound: ${platformPackage} is not installed. Either ${process.platform} ${process.arch} ` +
      "is not supported, or npm was told to skip optional dependencies.",
  );
  process.exit(1);
}

const child = spawn(binaryPath, process.argv.slice(2), { stdio: "inherit" });

// `polybound mcp` is long-running, so stopping this process must stop the binary too.
const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
for (const signal of signals) {
  process.on(signal, () => child.kill(signal));
}

child.on("error", (error) => {
  console.error(`polybound: could not run ${binaryPath}: ${error.message}`);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) {
    for (const name of signals) process.removeAllListeners(name);
    process.kill(process.pid, signal);
  } else {
    process.exit(code);
  }
});
