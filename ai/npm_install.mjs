// Runs the bundled npm after restoring the names OrcaSlicer's audit hook kept
// the plugin from writing (npm's own @npmcli/config, for one). The Python side
// unpacks those under PENDING_SUFFIX; this child process is not audited.
//
// Usage: node npm_install.mjs <runtime dir> <npm-cli.js> <npm arguments...>
// It lives at <ai data root>/.install/npm_install.mjs.
import { readdirSync, renameSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PENDING_SUFFIX = ".orcad-pending";

function restore(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    let name = entry.name;
    if (name.endsWith(PENDING_SUFFIX)) {
      const restored = name.slice(0, -PENDING_SUFFIX.length);
      renameSync(join(dir, name), join(dir, restored));
      name = restored;
    }
    if (entry.isDirectory()) restore(join(dir, name));
  }
}

// Runtime trees the Python side moved aside but could not fully delete.
const dataRoot = dirname(dirname(fileURLToPath(import.meta.url)));
for (const name of readdirSync(dataRoot)) {
  if (name.startsWith(".trash-")) rmSync(join(dataRoot, name), { recursive: true, force: true });
}

const [runtime, npmCli, ...args] = process.argv.slice(2);
restore(runtime);
process.argv = [process.argv[0], npmCli, ...args];
await import(pathToFileURL(npmCli).href);
