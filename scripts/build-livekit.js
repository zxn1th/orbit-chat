"use strict";

const fs = require("node:fs");
const path = require("node:path");
const esbuild = require("esbuild");
const { patchLiveKitWorker } = require("./livekit-worker-replay-patch");

const root = path.join(__dirname, "..");
const workerPackagePath = path.join(root, "node_modules/livekit-client/dist/livekit-client.e2ee.worker.mjs");
const outputPath = path.join(root, "public/livekit-e2ee-worker.js");

async function buildLiveKitWorker() {
  await esbuild.build({
    entryPoints: [path.join(__dirname, "livekit-worker-entry.js")],
    bundle: true,
    minify: true,
    platform: "browser",
    target: "es2022",
    format: "esm",
    outfile: outputPath,
    plugins: [
      {
        name: "orbit-livekit-frame-replay-window",
        setup(build) {
          build.onLoad({ filter: /livekit-client\.e2ee\.worker\.mjs$/ }, async ({ path: filePath }) => ({
            contents: patchLiveKitWorker(fs.readFileSync(filePath, "utf8")),
            loader: "js",
          }));
        },
      },
    ],
  });
  console.log(`Built ${path.relative(root, outputPath)} with the Orbit frame replay window.`);
}

if (require.main === module) {
  buildLiveKitWorker().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}

module.exports = { buildLiveKitWorker, workerPackagePath };
