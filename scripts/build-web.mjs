import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.join(rootDir, "dist");
const webDir = path.join(rootDir, "web");
const outDir = path.join(rootDir, "dist-web");
const libDir = path.join(outDir, "lib");
const vendorDir = path.join(libDir, "vendor");

const tldtsSource = path.join(rootDir, "node_modules", "tldts", "dist", "index.esm.min.js");
const tldtsTarget = path.join(vendorDir, "tldts.js");
const staticFiles = [
  "index.html",
  "styles.css",
  "app.js",
  "aj.svg",
  "fonts/archivo.woff2",
  "fonts/archivo.txt",
  "fonts/plex-mono.woff2",
  "fonts/plex-mono.txt",
];

rmSync(outDir, { recursive: true, force: true });
mkdirSync(vendorDir, { recursive: true });
mkdirSync(path.join(outDir, "fonts"));

const jsFiles = readdirSync(distDir).filter((name) => name.endsWith(".js"));
if (jsFiles.length === 0) {
  throw new Error(`No .js files found in ${distDir}. Run npm run build first.`);
}

for (const name of jsFiles) {
  copyFileSync(path.join(distDir, name), path.join(libDir, name));
}

copyFileSync(tldtsSource, tldtsTarget);

const domainPath = path.join(libDir, "domain.js");
const domainSource = readFileSync(domainPath, "utf8");
const rewritten = domainSource.replace(/from\s+["']tldts["']/g, 'from "./vendor/tldts.js"');

if (rewritten === domainSource) {
  throw new Error('Expected `from "tldts"` import in dist-web/lib/domain.js, but none matched.');
}
if (/from\s+["']tldts["']/.test(rewritten)) {
  throw new Error("Bare tldts import still present in dist-web/lib/domain.js after rewrite.");
}

writeFileSync(domainPath, rewritten, "utf8");

for (const name of staticFiles) {
  copyFileSync(path.join(webDir, name), path.join(outDir, name));
}

console.log(
  `Built static playground in ${path.relative(rootDir, outDir)} (${jsFiles.length} lib modules).`,
);
