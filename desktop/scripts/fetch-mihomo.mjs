#!/usr/bin/env node
/**
 * Fetch & SHA-256 verify official MetaCubeX/mihomo + Country.mmdb into
 * desktop/src-tauri/resources/ for Strategy A bundled Tauri releases.
 *
 * Usage:
 *   node desktop/scripts/fetch-mihomo.mjs [--platform windows|darwin|linux] [--arch x64|arm64]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RESOURCES_DIR = path.resolve(__dirname, "../src-tauri/resources");
const RELEASE_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MMDB_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb";
const WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip";
const WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

function parseArg(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const platform = parseArg("--platform", process.platform === "win32" ? "windows" : process.platform);
const arch = parseArg("--arch", process.arch);

function pickAsset(assets) {
  const table = {
    "windows:x64": [["mihomo-windows-amd64-compatible-v", "mihomo-windows-amd64-v"], ".zip"],
    "windows:arm64": [["mihomo-windows-arm64-v"], ".zip"],
    "darwin:arm64": [["mihomo-darwin-arm64-v"], ".gz"],
    "darwin:x64": [["mihomo-darwin-amd64-compatible-v", "mihomo-darwin-amd64-v"], ".gz"],
    "linux:x64": [["mihomo-linux-amd64-compatible-v", "mihomo-linux-amd64-v"], ".gz"],
    "linux:arm64": [["mihomo-linux-arm64-v"], ".gz"],
  };
  const spec = table[`${platform}:${arch}`];
  if (!spec) throw new Error(`Unsupported target: ${platform}:${arch}`);
  const [prefixes, ext] = spec;
  for (const prefix of prefixes) {
    const found = assets.find(
      (a) =>
        a.name.startsWith(prefix) &&
        a.name.endsWith(ext) &&
        !a.name.includes("go12") &&
        !a.name.includes("alpha")
    );
    if (found) return found;
  }
  throw new Error(`No Mihomo release asset matched ${platform}:${arch}`);
}

async function fetchBuffer(url, headers = {}) {
  const res = await fetch(url, {
    headers: { "User-Agent": "Kestrel-Crossing-Release-Builder", ...headers },
    redirect: "follow",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

async function main() {
  fs.mkdirSync(RESOURCES_DIR, { recursive: true });
  const ghHeaders = process.env.GITHUB_TOKEN
    ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}`, Accept: "application/vnd.github+json" }
    : { Accept: "application/vnd.github+json" };

  console.log(`[fetch-mihomo] Querying ${RELEASE_API} for ${platform}:${arch}...`);
  const relBuf = await fetchBuffer(RELEASE_API, ghHeaders);
  const release = JSON.parse(relBuf.toString("utf8"));
  const asset = pickAsset(release.assets || []);
  console.log(`[fetch-mihomo] Selected ${asset.name} (${release.tag_name})`);

  const archiveBuf = await fetchBuffer(asset.browser_download_url);
  const actualSha = crypto.createHash("sha256").update(archiveBuf).digest("hex");

  let expectedSha =
    typeof asset.digest === "string" && asset.digest.startsWith("sha256:")
      ? asset.digest.slice("sha256:".length).trim().toLowerCase()
      : null;

  if (!expectedSha) {
    const sumsAsset = (release.assets || []).find(
      (a) => a.name.toLowerCase().includes("sha256")
    );
    if (sumsAsset) {
      const sumsText = (await fetchBuffer(sumsAsset.browser_download_url)).toString("utf8");
      for (const line of sumsText.split(/\r?\n/)) {
        const [hash, file] = line.trim().split(/\s+/);
        if (file && file.replace(/^\*/, "") === asset.name) {
          expectedSha = hash.toLowerCase();
          break;
        }
      }
    }
  }

  if (expectedSha && actualSha !== expectedSha) {
    throw new Error(`SHA-256 mismatch for ${asset.name}: expected ${expectedSha}, got ${actualSha}`);
  }
  console.log(`[fetch-mihomo] Verified sha256=${actualSha}`);

  const outBin = path.join(RESOURCES_DIR, platform === "windows" ? "mihomo.exe" : "mihomo");
  if (asset.name.endsWith(".zip")) {
    const tmpZip = path.join(RESOURCES_DIR, ".mihomo-tmp.zip");
    const tmpExtract = path.join(RESOURCES_DIR, ".mihomo-tmp-extract");
    fs.writeFileSync(tmpZip, archiveBuf);
    fs.rmSync(tmpExtract, { recursive: true, force: true });
    if (process.platform === "win32") {
      execFileSync("powershell.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `Expand-Archive -Path '${tmpZip.replace(/'/g, "''")}' -DestinationPath '${tmpExtract.replace(/'/g, "''")}' -Force`,
      ]);
    } else {
      execFileSync("unzip", ["-o", tmpZip, "-d", tmpExtract]);
    }
    const exeName = fs
      .readdirSync(tmpExtract)
      .find((n) => n.toLowerCase().includes("mihomo") && n.toLowerCase().endsWith(".exe"));
    if (!exeName) throw new Error("mihomo*.exe not found inside zip");
    fs.copyFileSync(path.join(tmpExtract, exeName), outBin);
    fs.rmSync(tmpZip, { force: true });
    fs.rmSync(tmpExtract, { recursive: true, force: true });
  } else {
    const rawBin = zlib.gunzipSync(archiveBuf);
    fs.writeFileSync(outBin, rawBin);
    fs.chmodSync(outBin, 0o755);
  }
  console.log(`[fetch-mihomo] Bundled sidecar -> ${outBin}`);

  const mmdbPath = path.join(RESOURCES_DIR, "Country.mmdb");
  const mmdbBuf = await fetchBuffer(MMDB_URL);
  if (mmdbBuf.length < 100_000) throw new Error("Country.mmdb unexpectedly small");
  fs.writeFileSync(mmdbPath, mmdbBuf);
  console.log(`[fetch-mihomo] Bundled Country.mmdb (${mmdbBuf.length} bytes)`);

  if (platform === "windows") {
    console.log(`[fetch-mihomo] Fetching official WinTun driver (${WINTUN_URL})...`);
    const wtBuf = await fetchBuffer(WINTUN_URL);
    const wtSha = crypto.createHash("sha256").update(wtBuf).digest("hex");
    if (wtSha !== WINTUN_SHA256) {
      throw new Error(`wintun-0.14.1.zip SHA-256 mismatch: expected ${WINTUN_SHA256}, got ${wtSha}`);
    }
    const tmpWtZip = path.join(RESOURCES_DIR, ".wintun-tmp.zip");
    const tmpWtDir = path.join(RESOURCES_DIR, ".wintun-tmp-extract");
    fs.writeFileSync(tmpWtZip, wtBuf);
    fs.rmSync(tmpWtDir, { recursive: true, force: true });
    if (process.platform === "win32") {
      execFileSync("powershell.exe", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `Expand-Archive -Path '${tmpWtZip.replace(/'/g, "''")}' -DestinationPath '${tmpWtDir.replace(/'/g, "''")}' -Force`,
      ]);
    } else {
      execFileSync("unzip", ["-o", tmpWtZip, "-d", tmpWtDir]);
    }
    const wtArch = arch === "arm64" ? "arm64" : "amd64";
    const srcDll = path.join(tmpWtDir, "wintun", "bin", wtArch, "wintun.dll");
    const outDll = path.join(RESOURCES_DIR, "wintun.dll");
    if (!fs.existsSync(srcDll)) throw new Error(`wintun.dll not found at ${srcDll}`);
    fs.copyFileSync(srcDll, outDll);
    fs.rmSync(tmpWtZip, { force: true });
    fs.rmSync(tmpWtDir, { recursive: true, force: true });
    console.log(`[fetch-mihomo] Bundled wintun.dll (${wtArch}) -> ${outDll}`);
  }
}

main().catch((err) => {
  console.error("[fetch-mihomo] FAILED:", err);
  process.exit(1);
});
