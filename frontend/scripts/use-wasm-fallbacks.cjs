/**
 * Ensures Rollup and esbuild use their official WebAssembly packages
 * (@rollup/wasm-node and esbuild-wasm) on Windows machines where
 * Smart App Control / Application Control blocks unsigned .node / .exe binaries
 * inside OneDrive or workspace folders.
 */
const fs = require('node:fs');
const path = require('node:path');

const nodeModules = path.resolve(__dirname, '..', 'node_modules');

// 1. Copy @rollup/wasm-node/dist/* into rollup/dist/
const rollupDist = path.join(nodeModules, 'rollup', 'dist');
const wasmRollupDist = path.join(nodeModules, '@rollup', 'wasm-node', 'dist');

if (fs.existsSync(rollupDist) && fs.existsSync(wasmRollupDist)) {
  fs.cpSync(wasmRollupDist, rollupDist, { recursive: true, force: true });
}

// 2. Copy esbuild-wasm/* into esbuild/
const esbuildDir = path.join(nodeModules, 'esbuild');
const esbuildWasmDir = path.join(nodeModules, 'esbuild-wasm');

if (fs.existsSync(esbuildDir) && fs.existsSync(esbuildWasmDir)) {
  fs.cpSync(esbuildWasmDir, esbuildDir, { recursive: true, force: true });
}
