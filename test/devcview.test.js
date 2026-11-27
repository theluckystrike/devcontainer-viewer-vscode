'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseDevcontainer,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildEnvSpecMarkdown,
  buildEnvSpecCsv,
} = require('../src/devcview');
const { DevcontainerViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const samplePath = path.join(__dirname, '..', 'samples', 'devcontainer.json');
const cleanPath = path.join(__dirname, '..', 'samples', 'clean.devcontainer.json');
const sampleText = fs.readFileSync(samplePath, 'utf8');
const cleanText = fs.readFileSync(cleanPath, 'utf8');

test('parseDevcontainer parses JSONC image, features, extensions, ports, mounts, hooks and envs', () => {
  const p = parseDevcontainer(sampleText, 'devcontainer.json');
  assert.equal(p.container.name, 'Payments API Devcontainer');
  assert.equal(p.container.sourceType, 'image');
  assert.equal(p.container.remoteUser, 'root');
  assert.equal(p.features.length, 2);
  assert.equal(p.extensions.length, 3);
  assert.equal(p.ports.length, 2);
  assert.equal(p.mounts.length, 2);
  assert.equal(p.hooks.length, 2);
  assert.equal(p.envs.length, 2);
});

test('static findings catch privileged, root user, :latest image/feature, curl|sh, docker.sock and plaintext secret', () => {
  const p = parseDevcontainer(sampleText, 'devcontainer.json');
  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('privileged-container'));
  assert.ok(rules.has('root-remote-user'));
  assert.ok(rules.has('unpinned-latest-image'));
  assert.ok(rules.has('unpinned-feature'));
  assert.ok(rules.has('docker-socket-mount'));
  assert.ok(rules.has('curl-pipe-shell-hook'));
  assert.ok(rules.has('plaintext-env-secret'));
});

test('clean.devcontainer.json produces zero static findings', () => {
  const p = parseDevcontainer(cleanText, 'clean.devcontainer.json');
  assert.equal(p.container.remoteUser, 'node');
  assert.equal(p.findings.length, 0);
  assert.equal(p.stats.findingErrors, 0);
  assert.equal(p.stats.findingWarnings, 0);
});

test('DevcontainerViewModel filters by kind, findings and text', () => {
  const p = parseDevcontainer(sampleText, 'devcontainer.json');
  const vm = new DevcontainerViewModel(p, 'devcontainer.json', sampleText.length);
  assert.equal(vm.totalCount(), p.rows.length);
  assert.equal(vm.setFilter({ kind: 'feature' }), 2);
  assert.equal(vm.setFilter({ kind: 'extension' }), 3);
  assert.equal(vm.setFilter({ kind: 'port' }), 2);
  assert.equal(vm.setFilter({ kind: 'mount' }), 2);
  assert.equal(vm.setFilter({ kind: 'hook' }), 2);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 4);
  assert.ok(vm.setFilter({ text: 'docker.sock' }) >= 1);
  const d = vm.detail(1);
  assert.ok(d && d.name && Array.isArray(d.attrs));
});

test('buildAuditMarkdown, buildDiffMarkdown, buildEnvSpecMarkdown and buildEnvSpecCsv produce valid output', () => {
  const left = parseDevcontainer(sampleText, 'devcontainer.json');
  const right = parseDevcontainer(cleanText, 'clean.devcontainer.json');
  const audit = buildAuditMarkdown([{ fileName: 'devcontainer.json', parsed: left }]);
  assert.ok(audit.includes('# Devcontainer & Codespaces Security and Reproducibility Audit'));
  assert.ok(audit.includes('docker-socket-mount'));

  const diff = buildDiffMarkdown('devcontainer.json', left, 'clean.devcontainer.json', right);
  assert.ok(diff.includes('Feature Changes'));
  assert.ok(diff.includes('ms-azuretools.vscode-docker'));

  const md = buildEnvSpecMarkdown(left, 'devcontainer.json');
  assert.ok(md.includes('## Dev Container Features'));
  assert.ok(md.includes('dbaeumer.vscode-eslint'));

  const csv = buildEnvSpecCsv(left);
  assert.ok(csv.startsWith('Category,Section,Name,Value,Status,Line\n'));
  assert.ok(csv.includes('postCreateCommand'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const c = csp('vscode-webview:', 'abc123');
  assert.ok(c.includes("default-src 'none'"));
  assert.ok(c.includes("script-src 'nonce-abc123'"));
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'devcontainer.json', nonce: 'abc123' });
  assert.ok(html.includes('nonce="abc123"'));
  assert.ok(html.includes('zovoDevcview.getPro'));
});
