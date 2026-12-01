import { mkdir, readdir, readFile, rm, stat, writeFile, copyFile } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { stripTypeScriptTypes } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const UI_ROOT = __dirname;
const SRC_DIR = join(UI_ROOT, 'src');
const DIST_DIR = join(UI_ROOT, 'dist');

async function walkFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await walkFiles(fullPath)));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

export async function buildUi({ clean = true } = {}) {
  if (clean) {
    await rm(DIST_DIR, { recursive: true, force: true });
  }
  await mkdir(DIST_DIR, { recursive: true });

  // Copy static assets (index.html, styles.css)
  for (const asset of ['index.html', 'styles.css']) {
    const srcPath = join(UI_ROOT, asset);
    const dstPath = join(DIST_DIR, asset);
    await copyFile(srcPath, dstPath);
  }

  // Compile all ui/src/**/*.ts -> ui/dist/src/**/*.js
  const srcStats = await stat(SRC_DIR).catch(() => null);
  if (!srcStats || !srcStats.isDirectory()) {
    return { compiledFiles: [], copiedAssets: ['index.html', 'styles.css'] };
  }

  const allFiles = await walkFiles(SRC_DIR);
  const tsFiles = allFiles.filter((f) => extname(f) === '.ts' && !f.endsWith('.d.ts'));
  const compiledFiles = [];

  for (const tsPath of tsFiles) {
    const relFromSrc = relative(SRC_DIR, tsPath);
    const jsRel = relFromSrc.replace(/\.ts$/, '.js');
    const outPath = join(DIST_DIR, 'src', jsRel);
    await mkdir(dirname(outPath), { recursive: true });

    const source = await readFile(tsPath, 'utf8');
    const stripped = stripTypeScriptTypes(source, { mode: 'strip' });
    await writeFile(outPath, stripped, 'utf8');
    compiledFiles.push(outPath);
  }

  return {
    compiledFiles,
    copiedAssets: [join(DIST_DIR, 'index.html'), join(DIST_DIR, 'styles.css')],
  };
}

// Run directly if executed as CLI
const isMain = process.argv[1] && resolve(process.argv[1]) === __filename;
if (isMain) {
  const result = await buildUi();
  console.log(
    `[ui/build] Compiled ${result.compiledFiles.length} TypeScript module(s) and copied ${result.copiedAssets.length} static asset(s) to ui/dist/`,
  );
}
