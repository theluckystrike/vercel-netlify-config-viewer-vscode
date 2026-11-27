'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseEdgeConfig,
  describeCron,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/vercelview');
const { VercelNetlifyViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const vercelSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'vercel.json'), 'utf8');
const netlifySample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'netlify.toml'), 'utf8');
const redirectsSample = fs.readFileSync(path.join(__dirname, '..', 'samples', '_redirects'), 'utf8');
const headersSample = fs.readFileSync(path.join(__dirname, '..', 'samples', '_headers'), 'utf8');
const cleanSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean.vercel.json'), 'utf8');

test('parseEdgeConfig parses vercel.json routes, headers, crons, functions and static findings', () => {
  const p = parseEdgeConfig(vercelSample, 'vercel.json');
  assert.equal(p.meta.platform, 'Vercel (vercel.json)');
  assert.equal(p.routes.length, 4);
  assert.equal(p.headers.length, 2);
  assert.equal(p.crons.length, 2);
  assert.equal(p.functions.length, 1);

  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('shadowed-route'));
  assert.ok(rules.has('insecure-redirect-target'));
  assert.ok(rules.has('permissive-cors-wildcard'));
  assert.ok(rules.has('csp-unsafe-eval'));
  assert.ok(rules.has('csp-unsafe-inline'));
  assert.ok(rules.has('missing-hsts'));
  assert.ok(rules.has('missing-x-content-type-options'));
  assert.ok(rules.has('missing-frame-protection'));
  assert.ok(rules.has('invalid-cron-expression'));
  assert.ok(rules.has('plaintext-env-secret'));
});

test('parseEdgeConfig parses netlify.toml, _redirects and _headers', () => {
  const n = parseEdgeConfig(netlifySample, 'netlify.toml');
  assert.equal(n.meta.platform, 'Netlify (netlify.toml)');
  assert.equal(n.routes.length, 2);
  assert.equal(n.headers.length, 3);
  assert.equal(n.crons.length, 1);
  assert.equal(n.functions.length, 1);
  assert.ok(n.findings.some((f) => f.rule === 'plaintext-env-secret'));

  const r = parseEdgeConfig(redirectsSample, '_redirects');
  assert.equal(r.routes.length, 4);
  assert.ok(r.findings.some((f) => f.rule === 'shadowed-route'));

  const h = parseEdgeConfig(headersSample, '_headers');
  assert.equal(h.headers.length, 4);
  assert.equal(h.findings.length, 0);
});

test('clean.vercel.json produces zero static findings and valid cron previews', () => {
  const p = parseEdgeConfig(cleanSample, 'clean.vercel.json');
  assert.equal(p.findings.length, 0);
  assert.equal(p.stats.findingErrors, 0);
  assert.equal(p.stats.findingWarnings, 0);
  assert.equal(describeCron('*/15 * * * *').valid, true);
  assert.equal(describeCron('0 3 * * *').preview, 'Daily at 03:00 UTC');
  assert.equal(describeCron('bad cron').valid, false);
});

test('VercelNetlifyViewModel filters by kind, findings and text', () => {
  const p = parseEdgeConfig(vercelSample, 'vercel.json');
  const vm = new VercelNetlifyViewModel(p, 'vercel.json', vercelSample.length);
  assert.equal(vm.totalCount(), p.rows.length);
  assert.equal(vm.setFilter({ kind: 'route' }), 4);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 3);
  assert.ok(vm.setFilter({ text: 'cleanup' }) >= 1);
  const d = vm.detail(1);
  assert.ok(d && d.name && Array.isArray(d.attrs));
});

test('audit, diff and inventory Markdown/CSV builders produce valid output', () => {
  const left = parseEdgeConfig(vercelSample, 'vercel.json');
  const right = parseEdgeConfig(cleanSample, 'clean.vercel.json');
  const audit = buildAuditMarkdown([{ fileName: 'vercel.json', parsed: left }]);
  assert.ok(audit.includes('# Vercel & Netlify Routing, Security Header, CSP & Cron Audit'));
  assert.ok(audit.includes('csp-unsafe-eval'));

  const diff = buildDiffMarkdown('vercel.json', left, 'clean.vercel.json', right);
  assert.ok(diff.includes('Configuration Changes'));

  const md = buildInventoryMarkdown(left, 'vercel.json');
  assert.ok(md.includes('## Route Priority Map'));
  assert.ok(md.includes('## Cron Schedules'));

  const csv = buildInventoryCsv(left);
  assert.ok(csv.startsWith('Category,SourceOrName,TargetOrValue,Detail,Line\n'));
  assert.ok(csv.includes('/api/cron/cleanup'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const c = csp('vscode-webview:', 'abc123');
  assert.ok(c.includes("default-src 'none'"));
  assert.ok(c.includes("script-src 'nonce-abc123'"));
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'vercel.json', nonce: 'abc123' });
  assert.ok(html.includes('nonce="abc123"'));
  assert.ok(html.includes('zovoVercelview.getPro'));
});
