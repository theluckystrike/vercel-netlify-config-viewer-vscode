# Vercel & Netlify Config Viewer for VS Code

Inspect `vercel.json`, `netlify.toml`, `_redirects` and `_headers` files in VS Code without running the Vercel CLI, calling the Netlify API, or making any network requests. Edge deployment configs often ship with catch-all redirects that shadow later routes, missing HSTS or `X-Content-Type-Options` headers, permissive `Access-Control-Allow-Origin: *` policies, unsafe CSP `unsafe-inline` or `unsafe-eval` directives, or invalid cron expressions. This extension parses Vercel JSON, Netlify TOML, `_redirects` and `_headers` statically in plain JavaScript with zero cloud calls.

![Vercel & Netlify Config Viewer showing route priority map, rewrites, redirects, security headers, CSP audit, cron schedule preview and serverless functions](images/screenshot.png)

## What it opens

- `vercel.json` Vercel project configuration files.
- `netlify.toml` Netlify build, redirect, header and function configs.
- `_redirects` and `_headers` Netlify static routing and header rule files.
- Any matching file via the Command Palette or Explorer context menu (Open in Vercel & Netlify Config Viewer).
- Nothing to install, no Vercel or Netlify CLI invoked, no cloud or network calls.

## The free part

- Edge config summary bar: shows platform (`Vercel` or `Netlify`), framework or publish directory, line count, and counts for routes/redirects/rewrites, headers, crons, serverless/edge functions and static findings.
- Route priority map: ordered table of redirects, rewrites and proxy routes with source, destination, status code and force or permanent flags.
- Security headers and CSP audit: flags missing `Strict-Transport-Security`, missing `X-Content-Type-Options`, missing frame protection, wildcard CORS, unsafe CSP directives, shadowed catch-all routes and plaintext secrets in build environment variables.
- Dedicated tabs for Routes & Redirects, Headers & CSP, Crons & Functions, and Static Findings.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown routing, security header, CSP and cron audit for one file or a folder, compare two `vercel.json`, `netlify.toml`, `_redirects` or `_headers` files in Markdown, or export Markdown and CSV route, header, cron and function inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a long `vercel.json` or multi-section `netlify.toml` in plain text makes it easy to miss a catch-all redirect that shadows later rules, a wildcard CORS header on an API route, or an unsafe CSP directive. A local inspector puts route priority, security headers, cron schedules, functions and findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-vercel-netlify-config-viewer/](https://vscode.zovo.one/extensions/zovo-vercel-netlify-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
