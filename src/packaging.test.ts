import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();

function readRootFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function walkFiles(dir: string): string[] {
  const skip = new Set(['node_modules', 'dist', 'dist_exe', '.git', '.playwright-cli', '.aistudio']);
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

test('electron/main.cjs enforces security-by-design and 3-line MIT-SPDX header', () => {
  const mainCjs = readRootFile('electron/main.cjs');
  const firstThree = mainCjs.split(/\r?\n/).slice(0, 3);
  assert.equal(firstThree[0], '// SPDX-License-Identifier: MIT');
  assert.equal(firstThree[1], '// Copyright (c) 2026 Tiktakticus');
  assert.ok(firstThree[2].startsWith('// '));

  assert.ok(mainCjs.includes('contextIsolation: true'));
  assert.ok(mainCjs.includes('nodeIntegration: false'));
  assert.ok(mainCjs.includes('sandbox: true'));
  assert.ok(mainCjs.includes("parsed.protocol === 'https:'"));
  assert.ok(mainCjs.includes('shell.openExternal'));
  assert.ok(mainCjs.includes('width: 1280'));
  assert.ok(mainCjs.includes('height: 840'));
  assert.ok(mainCjs.includes('minWidth: 960'));
  assert.ok(mainCjs.includes('minHeight: 680'));
  assert.ok(mainCjs.includes('autoHideMenuBar: true'));
});

test('package.json electron-builder config and required bundled files are valid', () => {
  const pkg = JSON.parse(readRootFile('package.json'));
  assert.equal(pkg.main, 'electron/main.cjs');
  assert.equal(pkg.scripts['build:exe'], 'npm run build && electron-builder --win portable --x64');
  assert.ok(pkg.devDependencies.electron);
  assert.ok(pkg.devDependencies['electron-builder']);
  assert.equal(pkg.build.appId, `io.github.chrisbinda99-a11y.${pkg.name}`);
  assert.equal(pkg.build.copyright, 'Copyright © 2026 Tiktakticus');
  assert.equal(pkg.build.directories.output, 'dist_exe');
  assert.deepEqual(pkg.build.win.target, ['portable']);
  assert.equal(pkg.build.win.artifactName, '${productName}-v${version}-Windows-Portable.exe');

  for (const requiredFile of ['electron/main.cjs', 'LICENSE', 'PRIVACY.md', 'THIRD_PARTY_LICENSES.md', 'README.md']) {
    assert.ok(pkg.build.files.includes(requiredFile), `package.json build.files missing ${requiredFile}`);
    assert.ok(fs.existsSync(path.join(ROOT, requiredFile)), `Missing file ${requiredFile}`);
  }
});

test('1_KLICK_EXE_BAUEN.bat, packaging/build_exe.ps1, vite.config.ts, .gitignore, and GitHub workflows are properly configured', () => {
  const bat = readRootFile('1_KLICK_EXE_BAUEN.bat');
  assert.ok(bat.includes('set "PATH=C:\\Program Files\\nodejs;%PATH%"'));
  assert.ok(bat.includes('where node'));
  assert.ok(bat.includes('where npm'));
  assert.ok(bat.includes('https://nodejs.org/'));
  assert.ok(bat.includes('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\\build_exe.ps1"'));

  const ps1 = readRootFile('packaging/build_exe.ps1');
  assert.ok(ps1.includes('$env:Path = "C:\\Program Files\\nodejs;$env:Path"'));
  assert.ok(ps1.includes('for ($Attempt = 1; $Attempt -le 3; $Attempt++)'));
  assert.ok(ps1.includes('Start-Sleep -Seconds 2'));
  assert.ok(ps1.includes('OneDrive'));
  assert.ok(ps1.includes('C:\\build'));
  assert.ok(ps1.includes('npm install --legacy-peer-deps'));
  assert.ok(ps1.includes('npm run build:exe'));
  assert.ok(ps1.includes('SHA256SUMS.txt'));
  assert.ok(ps1.includes('explorer.exe'));

  const viteCfg = readRootFile('vite.config.ts');
  assert.ok(viteCfg.includes("base: './'"));
  assert.equal(viteCfg.includes('__dirname'), false);
  assert.ok(viteCfg.includes('import.meta.dirname'));

  const ciYml = readRootFile('.github/workflows/ci-and-pages.yml');
  assert.ok(ciYml.includes("node-version: '22'"));
  assert.equal(ciYml.includes("cache: 'npm'"), false);
  assert.ok(ciYml.includes('npm install --legacy-peer-deps'));

  const yml = readRootFile('.github/workflows/build-windows-exe.yml');
  assert.ok(yml.includes('runs-on: windows-latest'));
  assert.ok(yml.includes('workflow_dispatch:'));
  assert.ok(yml.includes("'v*'"));
  assert.ok(yml.includes("node-version: '22'"));
  assert.equal(yml.includes("cache: 'npm'"), false);
  assert.ok(yml.includes('Remove-Item -Path "dist_exe" -Recurse -Force'));
  assert.ok(yml.includes('npm install --legacy-peer-deps'));
  assert.ok(yml.includes('npm run build:exe'));
  assert.ok(yml.includes('Get-FileHash'));
  assert.ok(yml.includes('actions/upload-artifact@v4'));

  const gitignore = readRootFile('.gitignore');
  assert.ok(gitignore.includes('dist_exe/'));

  const thirdParty = readRootFile('THIRD_PARTY_LICENSES.md');
  assert.ok(thirdParty.toLowerCase().includes('electron'));
  assert.ok(thirdParty.toLowerCase().includes('electron-builder'));
});

test('repository contains zero email addresses across all project files', () => {
  const emailRegex = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const files = walkFiles(ROOT).filter((f) => !f.endsWith('bun.lock') && !f.endsWith('package-lock.json'));
  const hits: string[] = [];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const matches = content.match(emailRegex);
    if (matches) {
      hits.push(`${path.relative(ROOT, file)}: ${matches.join(', ')}`);
    }
  }
  assert.deepEqual(hits, []);
});
