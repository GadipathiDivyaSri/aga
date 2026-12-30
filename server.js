const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT_DIR = path.resolve(__dirname);
const ASSETS_DIR = path.join(ROOT_DIR, 'assets');

// Allowlist only public static assets in the repo root (prevents CWE-538 disclosure
// of server.js, generate-logo.js, package.json, bun.lock, metadata.json, dotfiles, etc.)
const PUBLIC_ROOT_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.svg',
  '.ico',
]);
const PUBLIC_ROOT_FILES = new Set(['robots.txt', 'sitemap.xml', 'llms.txt']);

const allowedRootFiles = new Map();
const cleanHtmlRoutes = new Map();

for (const entry of fs.readdirSync(ROOT_DIR, { withFileTypes: true })) {
  if (!entry.isFile() || entry.name.startsWith('.')) continue;
  const ext = path.extname(entry.name).toLowerCase();
  if (PUBLIC_ROOT_EXTENSIONS.has(ext) || PUBLIC_ROOT_FILES.has(entry.name)) {
    allowedRootFiles.set(`/${entry.name}`, entry.name);
    if (ext === '.html' || ext === '.htm') {
      const slug = entry.name.slice(0, -ext.length);
      cleanHtmlRoutes.set(`/${slug}`, entry.name);
    }
  }
}

app.disable('x-powered-by');

// Serve only the dedicated assets directory
app.use('/assets', express.static(ASSETS_DIR, {
  dotfiles: 'ignore',
  index: false,
  fallthrough: false,
}));

// Exact allowlist lookup for root public files and clean HTML routes (prevents CWE-22 traversal)
app.get('*', (req, res) => {
  let reqPath;
  try {
    reqPath = decodeURIComponent(req.path);
  } catch {
    return res.status(400).send('Bad Request');
  }

  if (reqPath === '/') {
    return res.sendFile('index.html', { root: ROOT_DIR });
  }

  const normalized = reqPath.replace(/\/+$/, '');
  const exactFile = allowedRootFiles.get(normalized);
  if (exactFile) {
    return res.sendFile(exactFile, { root: ROOT_DIR });
  }

  const htmlFile = cleanHtmlRoutes.get(normalized);
  if (htmlFile) {
    return res.sendFile(htmlFile, { root: ROOT_DIR });
  }

  // Return 404 for unknown routes, dotfiles (e.g. /.gitignore, /.env), or files with extensions
  if (
    normalized.startsWith('/.') ||
    normalized.includes('..') ||
    path.extname(normalized) ||
    normalized.indexOf('/', 1) !== -1
  ) {
    return res.status(404).send('Not Found');
  }

  return res.status(404).sendFile('index.html', { root: ROOT_DIR });
});

// Return clean status codes without leaking stack traces on static 403/404 errors
app.use((err, _req, res, _next) => {
  const status = err && (err.status || err.statusCode) ? err.status || err.statusCode : 500;
  res.status(status).send(status === 404 ? 'Not Found' : status === 403 ? 'Forbidden' : 'Internal Server Error');
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`WrindhaOS server running on http://0.0.0.0:${PORT}`);
});
