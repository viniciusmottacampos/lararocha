#!/usr/bin/env node
// Downloads an encrypted package from this repository, checks it, decrypts it and runs the
// installer that is inside it. Nothing else: no dependencies, no network calls besides the download.
//
// usage, from the root of the project that receives the files:
//   node install.mjs <key: 64 hex characters> [project dir]
import { execFileSync } from "node:child_process";
import { createDecipheriv, createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, normalize } from "node:path";
import { gunzipSync } from "node:zlib";

const PKG_URL = process.env.PKG_URL || "https://raw.githubusercontent.com/viniciusmottacampos/lararocha/ce4c4329566f9305597b1c32f950343bc4e57e2f/pkg.enc"; // the environment variable exists only for local tests
const PKG_SHA256 = "da796a10ba205b22c9f6ef1afd36c8af5af3bac7a1bb5edc90f1ab6a32d59de9";

const fail = (m) => {
  console.error("INSTALL FAILED: " + m);
  process.exit(1);
};

const key = Buffer.from(process.argv[2] ?? "", "hex");
if (key.length !== 32) fail("usage: node install.mjs <key: 64 hex characters> [project dir]");
const project = process.argv[3] ?? process.cwd();

// 1. download and check
let enc;
try {
  const res = await fetch(PKG_URL);
  if (!res.ok) fail("download returned HTTP " + res.status);
  enc = Buffer.from(await res.arrayBuffer());
} catch (e) {
  fail("could not download the package: " + e.message);
}
if (createHash("sha256").update(enc).digest("hex") !== PKG_SHA256) fail("the downloaded package is not the expected one (checksum)");

// 2. decrypt: AES-256-GCM, laid out as 12-byte IV, 16-byte tag, ciphertext
let tar;
try {
  const d = createDecipheriv("aes-256-gcm", key, enc.subarray(0, 12));
  d.setAuthTag(enc.subarray(12, 28));
  tar = gunzipSync(Buffer.concat([d.update(enc.subarray(28)), d.final()]));
} catch {
  fail("wrong key or damaged package");
}

// 3. unpack the tar (plain ustar: directories and regular files only)
const dir = mkdtempSync(join(tmpdir(), "pkg-"));
const field = (h, a, b) => {
  const s = h.subarray(a, b);
  const z = s.indexOf(0);
  return s.subarray(0, z < 0 ? s.length : z).toString("utf8");
};
let files = 0;
for (let off = 0; off + 512 <= tar.length; ) {
  const h = tar.subarray(off, off + 512);
  if (h.every((b) => b === 0)) break;
  const prefix = field(h, 345, 500);
  const name = normalize((prefix ? prefix + "/" : "") + field(h, 0, 100));
  const size = parseInt(field(h, 124, 136).trim() || "0", 8);
  const type = h[156] === 0 ? "0" : String.fromCharCode(h[156]);
  if (isAbsolute(name) || name.split(/[\\/]/).includes("..")) fail("unsafe path in the package");
  off += 512;
  if (type === "5") mkdirSync(join(dir, name), { recursive: true });
  else if (type === "0") {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), tar.subarray(off, off + size));
    files++;
  } else fail("unsupported entry in the package");
  off += Math.ceil(size / 512) * 512;
}
console.log(`package ok: ${enc.length} bytes, ${files} files unpacked`);

// 4. run the installer that came inside the package
try {
  execFileSync(process.execPath, [join(dir, "payload/apply.mjs"), project], { stdio: "inherit" });
} catch {
  process.exit(1);
}
