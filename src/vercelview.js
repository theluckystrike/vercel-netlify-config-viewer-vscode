'use strict';
// Offline static parser and security/routing auditor for vercel.json, netlify.toml, _redirects and _headers.
// Plain JavaScript only: zero Vercel/Netlify CLI execution, zero network or cloud calls.

const SECRET_KEY_RE = /(?:^|_)(secret|secret_key|api_key|token|password|pass|private_key|database_url|redis_url|jwt_secret|signing_key|stripe_key|webhook_secret|auth_key|access_key)$/i;

function stripTomlComment(raw) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) { escaped = false; continue; }
    if (inDouble && ch === '\\') { escaped = true; continue; }
    if (ch === "'" && !inDouble) { inSingle = !inSingle; continue; }
    if (ch === '"' && !inSingle) { inDouble = !inDouble; continue; }
    if (ch === '#' && !inSingle && !inDouble) return raw.slice(0, i).trim();
  }
  return raw.trim();
}

function unquote(v) {
  const s = String(v || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function isPlaceholderSecret(val) {
  const s = String(val || '').trim();
  return !s || /^@\S+/.test(s) || /^\$\{?[A-Z0-9_]+\}?$/.test(s) || /^(changeme|placeholder|example|your[-_])/i.test(s);
}

function describeCron(expr) {
  const raw = String(expr || '').trim();
  const presets = {
    '@hourly': 'Every hour at minute 0',
    '@daily': 'Every day at 00:00 UTC',
    '@weekly': 'Every Sunday at 00:00 UTC',
    '@monthly': 'First day of every month at 00:00 UTC',
    '@yearly': 'January 1 at 00:00 UTC',
  };
  if (presets[raw.toLowerCase()]) return { valid: true, preview: presets[raw.toLowerCase()] };
  const parts = raw.split(/\s+/).filter(Boolean);
  if (parts.length !== 5) return { valid: false, preview: 'Invalid cron expression (expected 5 fields)' };
  const [min, hr, dom, mon, dow] = parts;
  const fieldRe = /^(\*|\d+|\d+-\d+|\*\/\d+|\d+\/\d+|(\d+,)+\d+)$/;
  if (!parts.every((p) => fieldRe.test(p))) {
    return { valid: false, preview: 'Contains unrecognized cron field syntax' };
  }
  if (min === '*' && hr === '*' && dom === '*' && mon === '*' && dow === '*') return { valid: true, preview: 'Every minute (UTC)' };
  if (/^\*\/(\d+)$/.test(min) && hr === '*' && dom === '*' && mon === '*' && dow === '*') {
    return { valid: true, preview: `Every ${min.slice(2)} minutes (UTC)` };
  }
  if (/^\d+$/.test(min) && hr === '*' && dom === '*' && mon === '*' && dow === '*') {
    return { valid: true, preview: `Every hour at :${min.padStart(2, '0')} UTC` };
  }
  if (/^\d+$/.test(min) && /^\d+$/.test(hr) && dom === '*' && mon === '*' && dow === '*') {
    return { valid: true, preview: `Daily at ${hr.padStart(2, '0')}:${min.padStart(2, '0')} UTC` };
  }
  if (/^\d+$/.test(min) && /^\*\/(\d+)$/.test(hr) && dom === '*' && mon === '*' && dow === '*') {
    return { valid: true, preview: `Every ${hr.slice(2)} hours at :${min.padStart(2, '0')} UTC` };
  }
  return { valid: true, preview: `Min ${min}, Hr ${hr}, Day ${dom}, Mon ${mon}, DoW ${dow} (UTC)` };
}

function isCatchAllPattern(src) {
  const s = String(src || '').trim();
  return s === '/*' || s === '/(.*)' || s === '/:path*' || s === '/((?!api).*)' || s === '/**';
}

function auditHeadersAndRoutes({ routes, headers, crons, findings, hasHeaders }) {
  // 1. Route shadowing check: catch-all before later routes
  let firstCatchAll = null;
  for (let i = 0; i < routes.length; i += 1) {
    const r = routes[i];
    if (firstCatchAll && i > firstCatchAll.order - 1) {
      findings.push({
        severity: 'warning',
        category: 'routing',
        rule: 'shadowed-route',
        line: r.line,
        target: `${r.source} -> ${r.destination}`,
        message: `Rule #${r.order} (${r.source}) appears after catch-all rule #${firstCatchAll.order} (${firstCatchAll.source}) and may never match.`,
      });
    }
    if (!firstCatchAll && isCatchAllPattern(r.source)) {
      firstCatchAll = r;
    }
    if (/^https?:\/\/[^/]*\$\{?|\{\{/.test(r.destination) || (r.kind === 'redirect' && /^http:\/\//i.test(r.destination))) {
      findings.push({
        severity: 'warning',
        category: 'routing',
        rule: 'insecure-redirect-target',
        line: r.line,
        target: r.source,
        message: `Redirect from "${r.source}" points to insecure HTTP destination "${r.destination}".`,
      });
    }
  }

  // 2. Security headers and CSP audit
  const seenKeys = new Set();
  for (const h of headers) {
    const k = h.key.toLowerCase();
    seenKeys.add(k);
    if (k === 'access-control-allow-origin' && h.value.trim() === '*') {
      findings.push({
        severity: 'warning',
        category: 'headers',
        rule: 'permissive-cors-wildcard',
        line: h.line,
        target: `${h.source} :: ${h.key}`,
        message: `Access-Control-Allow-Origin is "*" on "${h.source}"; restrict origins on authenticated or API routes.`,
      });
    }
    if (k === 'content-security-policy') {
      if (/unsafe-eval/i.test(h.value)) {
        findings.push({
          severity: 'error',
          category: 'csp',
          rule: 'csp-unsafe-eval',
          line: h.line,
          target: `${h.source} :: Content-Security-Policy`,
          message: `CSP on "${h.source}" permits 'unsafe-eval', weakening XSS protection.`,
        });
      }
      if (/unsafe-inline/i.test(h.value)) {
        findings.push({
          severity: 'warning',
          category: 'csp',
          rule: 'csp-unsafe-inline',
          line: h.line,
          target: `${h.source} :: Content-Security-Policy`,
          message: `CSP on "${h.source}" permits 'unsafe-inline'; prefer nonces or hashes.`,
        });
      }
    }
  }

  if (hasHeaders || headers.length > 0) {
    if (!seenKeys.has('strict-transport-security')) {
      findings.push({
        severity: 'warning',
        category: 'headers',
        rule: 'missing-hsts',
        line: 1,
        target: 'headers.Strict-Transport-Security',
        message: 'No Strict-Transport-Security (HSTS) header configured.',
      });
    }
    if (!seenKeys.has('x-content-type-options')) {
      findings.push({
        severity: 'warning',
        category: 'headers',
        rule: 'missing-x-content-type-options',
        line: 1,
        target: 'headers.X-Content-Type-Options',
        message: 'No X-Content-Type-Options: nosniff header configured.',
      });
    }
    const hasFrameGuard = seenKeys.has('x-frame-options')
      || headers.some((h) => h.key.toLowerCase() === 'content-security-policy' && /frame-ancestors/i.test(h.value));
    if (!hasFrameGuard) {
      findings.push({
        severity: 'warning',
        category: 'headers',
        rule: 'missing-frame-protection',
        line: 1,
        target: 'headers.X-Frame-Options',
        message: 'No X-Frame-Options or CSP frame-ancestors directive configured for clickjacking protection.',
      });
    }
  }

  // 3. Cron schedule validation
  for (const c of crons) {
    if (!c.valid) {
      findings.push({
        severity: 'error',
        category: 'cron',
        rule: 'invalid-cron-expression',
        line: c.line,
        target: c.path,
        message: `Cron "${c.path}" has invalid schedule "${c.schedule}": ${c.preview}.`,
      });
    }
  }
}

function findLine(lines, needle, startFrom = 0) {
  const n = String(needle || '');
  if (!n) return startFrom + 1;
  for (let i = startFrom; i < lines.length; i += 1) {
    if (lines[i].includes(n)) return i + 1;
  }
  return 1;
}

function parseVercelJson(text, fileName) {
  const lines = text.split(/\r?\n/);
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Expected a JSON object in ${fileName}.`);
  }

  const meta = {
    platform: 'Vercel (vercel.json)',
    target: data.framework || data.outputDirectory || '(auto)',
    regions: Array.isArray(data.regions) && data.regions.length ? data.regions.join(', ') : '(default)',
    buildCommand: data.buildCommand || '(default)',
  };

  const routes = [];
  const headers = [];
  const crons = [];
  const functions = [];
  const findings = [];
  const rawRows = [];

  let order = 0;

  if (Array.isArray(data.redirects)) {
    for (const r of data.redirects) {
      if (!r || typeof r !== 'object') continue;
      order += 1;
      const line = findLine(lines, r.source || r.destination || '');
      const status = r.statusCode || (r.permanent ? 308 : 307);
      const item = {
        order,
        line,
        kind: 'redirect',
        source: String(r.source || ''),
        destination: String(r.destination || ''),
        status: String(status),
        flags: r.permanent ? 'permanent' : 'temporary',
      };
      routes.push(item);
      rawRows.push({
        line,
        section: 'redirects',
        kind: 'route',
        name: `#${order} ${item.source}`,
        signature: `${item.destination} (${item.status}, ${item.flags})`,
        badge: `redirect ${item.status}`,
        raw: JSON.stringify(r),
      });
    }
  }

  if (Array.isArray(data.rewrites)) {
    for (const r of data.rewrites) {
      if (!r || typeof r !== 'object') continue;
      order += 1;
      const line = findLine(lines, r.source || r.destination || '');
      const item = {
        order,
        line,
        kind: 'rewrite',
        source: String(r.source || ''),
        destination: String(r.destination || ''),
        status: '200',
        flags: 'rewrite',
      };
      routes.push(item);
      rawRows.push({
        line,
        section: 'rewrites',
        kind: 'route',
        name: `#${order} ${item.source}`,
        signature: `${item.destination} (rewrite)`,
        badge: 'rewrite',
        raw: JSON.stringify(r),
      });
    }
  }

  if (Array.isArray(data.routes)) {
    for (const r of data.routes) {
      if (!r || typeof r !== 'object') continue;
      order += 1;
      const line = findLine(lines, r.src || r.dest || '');
      const item = {
        order,
        line,
        kind: 'route',
        source: String(r.src || '(handler)'),
        destination: String(r.dest || r.handle || '(pass-through)'),
        status: String(r.status || '200'),
        flags: r.continue ? 'continue' : 'terminal',
      };
      routes.push(item);
      rawRows.push({
        line,
        section: 'routes',
        kind: 'route',
        name: `#${order} ${item.source}`,
        signature: `${item.destination} (${item.status})`,
        badge: 'route',
        raw: JSON.stringify(r),
      });
    }
  }

  if (Array.isArray(data.headers)) {
    for (const block of data.headers) {
      if (!block || typeof block !== 'object') continue;
      const src = String(block.source || '/*');
      const list = Array.isArray(block.headers) ? block.headers : [];
      for (const h of list) {
        if (!h || !h.key) continue;
        const line = findLine(lines, h.key);
        const item = { line, source: src, key: String(h.key), value: String(h.value || '') };
        headers.push(item);
        rawRows.push({
          line,
          section: 'headers',
          kind: 'header',
          name: `${src} :: ${item.key}`,
          signature: item.value,
          badge: item.key.toLowerCase() === 'content-security-policy' ? 'csp' : 'header',
          raw: `${item.key}: ${item.value}`,
        });
      }
    }
  }

  if (Array.isArray(data.crons)) {
    for (const c of data.crons) {
      if (!c || typeof c !== 'object') continue;
      const line = findLine(lines, c.path || c.schedule || '');
      const desc = describeCron(c.schedule);
      const item = {
        line,
        path: String(c.path || '(unset)'),
        schedule: String(c.schedule || ''),
        valid: desc.valid,
        preview: desc.preview,
      };
      crons.push(item);
      rawRows.push({
        line,
        section: 'crons',
        kind: 'cron',
        name: item.path,
        signature: `${item.schedule} — ${item.preview}`,
        badge: 'cron',
        raw: JSON.stringify(c),
      });
    }
  }

  if (data.functions && typeof data.functions === 'object') {
    for (const [pattern, cfg] of Object.entries(data.functions)) {
      const line = findLine(lines, pattern);
      const c = cfg && typeof cfg === 'object' ? cfg : {};
      const item = {
        line,
        name: pattern,
        runtime: c.runtime || 'nodejs',
        memory: c.memory ? `${c.memory} MB` : '(default)',
        maxDuration: c.maxDuration ? `${c.maxDuration}s` : '(default)',
        regions: Array.isArray(c.regions) ? c.regions.join(', ') : meta.regions,
      };
      functions.push(item);
      rawRows.push({
        line,
        section: 'functions',
        kind: 'function',
        name: pattern,
        signature: `mem=${item.memory}, maxDuration=${item.maxDuration}, runtime=${item.runtime}`,
        badge: 'function',
        raw: `${pattern}: ${JSON.stringify(c)}`,
      });
      if (Number(c.maxDuration) > 300) {
        findings.push({
          severity: 'warning',
          category: 'functions',
          rule: 'high-function-timeout',
          line,
          target: `functions.${pattern}`,
          message: `Function "${pattern}" sets maxDuration=${c.maxDuration}s; verify plan limits and timeout budgets.`,
        });
      }
    }
  }

  if (data.env && typeof data.env === 'object') {
    for (const [k, v] of Object.entries(data.env)) {
      const line = findLine(lines, k);
      const isSecret = SECRET_KEY_RE.test(k) && !isPlaceholderSecret(v);
      const val = isSecret ? `${String(v).slice(0, 4)}*** (literal)` : String(v);
      rawRows.push({
        line,
        section: 'env',
        kind: 'config',
        name: `env.${k}`,
        signature: val,
        badge: 'env',
        raw: isSecret ? `"${k}": "<redacted literal secret>"` : `"${k}": ${JSON.stringify(v)}`,
      });
      if (isSecret) {
        findings.push({
          severity: 'error',
          category: 'secrets',
          rule: 'plaintext-env-secret',
          line,
          target: `env.${k}`,
          message: `Secret "${k}" is hardcoded in vercel.json env; use Vercel Environment Variables instead.`,
        });
      }
    }
  }

  for (const key of ['framework', 'buildCommand', 'outputDirectory', 'cleanUrls', 'trailingSlash']) {
    if (data[key] !== undefined) {
      const line = findLine(lines, `"${key}"`);
      rawRows.push({
        line,
        section: 'core',
        kind: 'config',
        name: key,
        signature: String(data[key]),
        badge: 'core',
        raw: `"${key}": ${JSON.stringify(data[key])}`,
      });
    }
  }

  auditHeadersAndRoutes({ routes, headers, crons, findings, hasHeaders: true });

  return finalizeResult(fileName, lines.length, meta, routes, headers, crons, functions, findings, rawRows, 'Vercel');
}

function parseNetlifyToml(text, fileName) {
  const lines = text.split(/\r?\n/);
  const meta = {
    platform: 'Netlify (netlify.toml)',
    target: '(not set)',
    regions: 'global-edge',
    buildCommand: '(not set)',
  };

  const routes = [];
  const headers = [];
  const crons = [];
  const functions = [];
  const findings = [];
  const rawRows = [];

  let section = 'root';
  let curRedirect = null;
  let curHeader = null;
  let curEdgeFn = null;
  let order = 0;

  function flushRedirect() {
    if (!curRedirect) return;
    order += 1;
    const status = String(curRedirect.status || '301');
    const isRewrite = status === '200';
    const item = {
      order,
      line: curRedirect.line,
      kind: isRewrite ? 'rewrite' : 'redirect',
      source: curRedirect.from || '/*',
      destination: curRedirect.to || '/',
      status,
      flags: curRedirect.force ? 'force' : (isRewrite ? 'rewrite' : 'standard'),
    };
    routes.push(item);
    rawRows.push({
      line: item.line,
      section: 'redirects',
      kind: 'route',
      name: `#${order} ${item.source}`,
      signature: `${item.destination} (${item.status}${curRedirect.force ? '!' : ''})`,
      badge: `${item.kind} ${item.status}`,
      raw: `${item.source} -> ${item.destination} ${item.status}${curRedirect.force ? '!' : ''}`,
    });
    curRedirect = null;
  }

  function flushHeader() {
    if (!curHeader) return;
    for (const h of curHeader.values) {
      headers.push({ line: h.line, source: curHeader.forPath, key: h.key, value: h.value });
      rawRows.push({
        line: h.line,
        section: 'headers',
        kind: 'header',
        name: `${curHeader.forPath} :: ${h.key}`,
        signature: h.value,
        badge: h.key.toLowerCase() === 'content-security-policy' ? 'csp' : 'header',
        raw: `${h.key} = "${h.value}"`,
      });
    }
    curHeader = null;
  }

  function flushEdgeFn() {
    if (!curEdgeFn) return;
    const item = {
      line: curEdgeFn.line,
      name: curEdgeFn.function || curEdgeFn.path || '(edge)',
      runtime: 'edge (Deno)',
      memory: '(edge)',
      maxDuration: '(edge)',
      regions: curEdgeFn.path || '/*',
    };
    functions.push(item);
    rawRows.push({
      line: item.line,
      section: 'edge_functions',
      kind: 'function',
      name: item.name,
      signature: `path=${item.regions}, runtime=${item.runtime}`,
      badge: 'edge_function',
      raw: `edge_function ${item.name} -> ${item.regions}`,
    });
    curEdgeFn = null;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const clean = stripTomlComment(lines[i]);
    if (!clean) continue;

    const arrSec = clean.match(/^\[\[([^\]]+)\]\]$/);
    if (arrSec) {
      flushRedirect();
      flushHeader();
      flushEdgeFn();
      section = arrSec[1].trim();
      if (section === 'redirects') curRedirect = { line: lineNo, from: '', to: '', status: '301', force: false };
      if (section === 'headers') curHeader = { line: lineNo, forPath: '/*', values: [] };
      if (section === 'edge_functions') curEdgeFn = { line: lineNo, path: '', function: '' };
      continue;
    }

    const tblSec = clean.match(/^\[([^\]]+)\]$/);
    if (tblSec) {
      const nextSec = tblSec[1].trim();
      if (nextSec !== 'headers.values') {
        flushRedirect();
        flushHeader();
        flushEdgeFn();
      }
      section = nextSec;
      continue;
    }

    const kv = clean.match(/^([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*=\s*(.*)$/);
    if (!kv) continue;
    const key = unquote(kv[1]);
    const val = unquote(kv[2]);

    if (section === 'build') {
      if (key === 'publish') meta.target = val;
      if (key === 'command') meta.buildCommand = val;
      rawRows.push({ line: lineNo, section: 'build', kind: 'config', name: `build.${key}`, signature: val, badge: 'build', raw: lines[i].trim() });
    } else if (section === 'build.environment' || section.endsWith('.environment')) {
      const isSecret = SECRET_KEY_RE.test(key) && !isPlaceholderSecret(val);
      const disp = isSecret ? `${val.slice(0, 4)}*** (literal)` : val;
      rawRows.push({ line: lineNo, section, kind: 'config', name: `${section}.${key}`, signature: disp, badge: 'env', raw: isSecret ? `${key} = "<redacted>"` : lines[i].trim() });
      if (isSecret) {
        findings.push({
          severity: 'error',
          category: 'secrets',
          rule: 'plaintext-env-secret',
          line: lineNo,
          target: `${section}.${key}`,
          message: `Secret "${key}" is hardcoded in [${section}]; move it to Netlify UI environment variables.`,
        });
      }
    } else if (section === 'redirects' && curRedirect) {
      if (key === 'from') curRedirect.from = val;
      if (key === 'to') curRedirect.to = val;
      if (key === 'status') curRedirect.status = val;
      if (key === 'force') curRedirect.force = val === 'true';
    } else if (section === 'headers' && curHeader && key === 'for') {
      curHeader.forPath = val;
    } else if (section === 'headers.values' && curHeader) {
      curHeader.values.push({ line: lineNo, key, value: val });
    } else if (section === 'edge_functions' && curEdgeFn) {
      if (key === 'path') curEdgeFn.path = val;
      if (key === 'function') curEdgeFn.function = val;
    } else if (section.startsWith('functions')) {
      const fnName = section === 'functions' ? key : section.slice('functions.'.length);
      if (key === 'schedule') {
        const desc = describeCron(val);
        crons.push({ line: lineNo, path: fnName, schedule: val, valid: desc.valid, preview: desc.preview });
        rawRows.push({ line: lineNo, section, kind: 'cron', name: fnName, signature: `${val} — ${desc.preview}`, badge: 'cron', raw: lines[i].trim() });
      } else {
        functions.push({ line: lineNo, name: `${section}.${key}`, runtime: 'nodejs', memory: '(default)', maxDuration: '(default)', regions: val });
        rawRows.push({ line: lineNo, section, kind: 'function', name: `${section}.${key}`, signature: val, badge: 'function', raw: lines[i].trim() });
      }
    } else {
      rawRows.push({ line: lineNo, section, kind: 'config', name: `${section}.${key}`, signature: val, badge: section.split('.')[0], raw: lines[i].trim() });
    }
  }

  flushRedirect();
  flushHeader();
  flushEdgeFn();
  auditHeadersAndRoutes({ routes, headers, crons, findings, hasHeaders: true });

  return finalizeResult(fileName, lines.length, meta, routes, headers, crons, functions, findings, rawRows, 'Netlify');
}

function parseRedirectsFile(text, fileName) {
  const lines = text.split(/\r?\n/);
  const meta = { platform: 'Netlify (_redirects)', target: 'static-routing', regions: 'global-edge', buildCommand: '(n/a)' };
  const routes = [];
  const findings = [];
  const rawRows = [];
  let order = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    const parts = raw.split(/\s+/);
    if (parts.length < 2) continue;
    order += 1;
    const source = parts[0];
    const destination = parts[1];
    const statusRaw = parts[2] || '301';
    const force = statusRaw.endsWith('!');
    const status = statusRaw.replace(/!$/, '');
    const isRewrite = status === '200';
    const item = {
      order,
      line: i + 1,
      kind: isRewrite ? 'rewrite' : 'redirect',
      source,
      destination,
      status,
      flags: force ? 'force' : (isRewrite ? 'rewrite' : 'standard'),
    };
    routes.push(item);
    rawRows.push({
      line: i + 1,
      section: '_redirects',
      kind: 'route',
      name: `#${order} ${source}`,
      signature: `${destination} (${statusRaw})`,
      badge: `${item.kind} ${status}`,
      raw,
    });
  }

  auditHeadersAndRoutes({ routes, headers: [], crons: [], findings, hasHeaders: false });
  return finalizeResult(fileName, lines.length, meta, routes, [], [], [], findings, rawRows, 'Netlify');
}

function parseHeadersFile(text, fileName) {
  const lines = text.split(/\r?\n/);
  const meta = { platform: 'Netlify (_headers)', target: 'security-headers', regions: 'global-edge', buildCommand: '(n/a)' };
  const headers = [];
  const findings = [];
  const rawRows = [];
  let curPath = '/*';

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!/^\s/.test(raw) && !trimmed.includes(':')) {
      curPath = trimmed;
      continue;
    }
    const colon = trimmed.indexOf(':');
    if (colon > 0) {
      const key = trimmed.slice(0, colon).trim();
      const value = trimmed.slice(colon + 1).trim();
      headers.push({ line: i + 1, source: curPath, key, value });
      rawRows.push({
        line: i + 1,
        section: '_headers',
        kind: 'header',
        name: `${curPath} :: ${key}`,
        signature: value,
        badge: key.toLowerCase() === 'content-security-policy' ? 'csp' : 'header',
        raw: trimmed,
      });
    }
  }

  auditHeadersAndRoutes({ routes: [], headers, crons: [], findings, hasHeaders: true });
  return finalizeResult(fileName, lines.length, meta, [], headers, [], [], findings, rawRows, 'Netlify');
}

function finalizeResult(fileName, totalLines, meta, routes, headers, crons, functions, findings, rawRows, platformLabel) {
  const rows = rawRows.map((r, idx) => {
    const rowFindings = findings.filter((f) => f.line === r.line && (f.line !== 1 || idx === 0));
    const errCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warnCount = rowFindings.filter((f) => f.severity === 'warning').length;
    return {
      index: idx + 1,
      line: r.line,
      name: r.name,
      kind: r.kind,
      section: r.section,
      signature: r.signature,
      badge: r.badge,
      risk: errCount > 0 ? `${errCount} error${errCount > 1 ? 's' : ''}` : (warnCount > 0 ? `${warnCount} warning${warnCount > 1 ? 's' : ''}` : 'ok'),
      errorCount: errCount,
      warningCount: warnCount,
      raw: r.raw,
      findings: rowFindings,
      attrs: [
        { key: 'Platform', value: platformLabel },
        { key: 'Section', value: r.section },
        { key: 'Entry', value: r.name },
        { key: 'Value', value: r.signature },
        { key: 'Line', value: String(r.line) },
      ],
    };
  });

  return {
    fileName,
    totalLines,
    meta,
    routes,
    headers,
    crons,
    functions,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      routeCount: routes.length,
      headerCount: headers.length,
      cronCount: crons.length,
      functionCount: functions.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseEdgeConfig(input, fileName = 'vercel.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const base = String(fileName || '').toLowerCase();
  if (base === '_redirects') return parseRedirectsFile(text, fileName);
  if (base === '_headers') return parseHeadersFile(text, fileName);
  if (base.endsWith('.toml') || (/^\s*\[build\]/m.test(text) && !text.trim().startsWith('{'))) {
    return parseNetlifyToml(text, fileName);
  }
  return parseVercelJson(text, fileName);
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# Vercel & Netlify Routing, Security Header, CSP & Cron Audit',
    '',
    'Generated offline by Vercel & Netlify Config Viewer (zero CLI or cloud calls).',
    '',
    '## Summary',
    '',
    '| File | Platform | Routes | Headers | Crons | Functions | Errors | Warnings |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const item of entries) {
    const p = item.parsed;
    lines.push(`| ${item.fileName} | ${p.meta.platform} | ${p.stats.routeCount} | ${p.stats.headerCount} | ${p.stats.cronCount} | ${p.stats.functionCount} | ${p.stats.findingErrors} | ${p.stats.findingWarnings} |`);
  }
  lines.push('');

  for (const item of entries) {
    const p = item.parsed;
    lines.push(`## ${item.fileName}`, '');
    if (!p.findings.length) {
      lines.push('No static routing, security header, CSP or cron findings detected.', '');
      continue;
    }
    lines.push('| Severity | Category | Rule | Line | Target | Finding |', '| --- | --- | --- | ---: | --- | --- |');
    for (const f of p.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    `# Edge Config Diff: ${leftName} vs ${rightName}`,
    '',
    '## Overview',
    '',
    `| Field | ${leftName} | ${rightName} |`,
    '| --- | --- | --- |',
    `| Platform | ${left.meta.platform} | ${right.meta.platform} |`,
    `| Routes | ${left.stats.routeCount} | ${right.stats.routeCount} |`,
    `| Headers | ${left.stats.headerCount} | ${right.stats.headerCount} |`,
    `| Crons | ${left.stats.cronCount} | ${right.stats.cronCount} |`,
    `| Functions | ${left.stats.functionCount} | ${right.stats.functionCount} |`,
    `| Errors / Warnings | ${left.stats.findingErrors} / ${left.stats.findingWarnings} | ${right.stats.findingErrors} / ${right.stats.findingWarnings} |`,
    '',
  ];

  const lMap = new Map(left.rows.map((r) => [r.name, r.signature]));
  const rMap = new Map(right.rows.map((r) => [r.name, r.signature]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  const changed = [];
  for (const k of keys) {
    const lv = lMap.has(k) ? lMap.get(k) : '(missing)';
    const rv = rMap.has(k) ? rMap.get(k) : '(missing)';
    if (lv !== rv) changed.push({ key: k, left: lv, right: rv });
  }

  lines.push('## Configuration Changes', '');
  if (!changed.length) {
    lines.push('No differences found across parsed configuration entries.');
  } else {
    lines.push(`| Entry | ${leftName} | ${rightName} |`, '| --- | --- | --- |');
    for (const c of changed) {
      lines.push(`| \`${c.key}\` | \`${c.left}\` | \`${c.right}\` |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildInventoryCsv(parsed) {
  const lines = ['Category,SourceOrName,TargetOrValue,Detail,Line'];
  for (const r of parsed.routes) {
    lines.push(['route', r.source, r.destination, `order=${r.order}; kind=${r.kind}; status=${r.status}; flags=${r.flags}`, r.line].map(csvCell).join(','));
  }
  for (const h of parsed.headers) {
    lines.push(['header', `${h.source} :: ${h.key}`, h.value, 'security/http', h.line].map(csvCell).join(','));
  }
  for (const c of parsed.crons) {
    lines.push(['cron', c.path, c.schedule, c.preview, c.line].map(csvCell).join(','));
  }
  for (const f of parsed.functions) {
    lines.push(['function', f.name, f.runtime, `memory=${f.memory}; maxDuration=${f.maxDuration}; regions=${f.regions}`, f.line].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Route, Header, Cron & Function Inventory: ${fileName}`,
    '',
    `- Platform: \`${parsed.meta.platform}\``,
    `- Framework / Publish: \`${parsed.meta.target}\``,
    `- Regions: \`${parsed.meta.regions}\``,
    '',
    '## Route Priority Map',
    '',
    '| Order | Kind | Source | Destination | Status | Flags | Line |',
    '| ---: | --- | --- | --- | ---: | --- | ---: |',
  ];
  for (const r of parsed.routes) {
    lines.push(`| ${r.order} | ${r.kind} | \`${r.source}\` | \`${r.destination}\` | ${r.status} | ${r.flags} | ${r.line} |`);
  }
  if (!parsed.routes.length) lines.push('| - | (none) | - | - | - | - | - |');

  lines.push('', '## Security & HTTP Headers', '', '| Path | Header | Value | Line |', '| --- | --- | --- | ---: |');
  for (const h of parsed.headers) {
    lines.push(`| \`${h.source}\` | \`${h.key}\` | \`${h.value}\` | ${h.line} |`);
  }
  if (!parsed.headers.length) lines.push('| (none) | - | - | - |');

  lines.push('', '## Cron Schedules', '', '| Path / Function | Schedule | Preview | Line |', '| --- | --- | --- | ---: |');
  for (const c of parsed.crons) {
    lines.push(`| \`${c.path}\` | \`${c.schedule}\` | ${c.preview} | ${c.line} |`);
  }
  if (!parsed.crons.length) lines.push('| (none) | - | - | - |');

  lines.push('', '## Serverless & Edge Functions', '', '| Function / Pattern | Runtime | Memory | Max Duration | Regions / Path | Line |', '| --- | --- | --- | --- | --- | ---: |');
  for (const f of parsed.functions) {
    lines.push(`| \`${f.name}\` | ${f.runtime} | ${f.memory} | ${f.maxDuration} | ${f.regions} | ${f.line} |`);
  }
  if (!parsed.functions.length) lines.push('| (none) | - | - | - | - | - |');
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseEdgeConfig,
  describeCron,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
