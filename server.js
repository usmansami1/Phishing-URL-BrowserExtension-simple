/**
 * ============================================================================
 * FILE: server.js
 * ============================================================================
 * PURPOSE:
 *   Minimal Express web server for running and previewing PhishGuard in a
 *   standard browser (outside of Chrome Extensions) on port 3000.
 *
 * WHAT THIS FILE DOES:
 *   1. Serves static files (index.html, src/, icons/, background videos).
 *   2. Routes "/" to index.html (Security Status Preview + inline Scanner).
 *   3. Redirects "/scanner" and "/scanner.html" to "/index.html?mode=scanner".
 *
 * PROJECT MAP:
 *   Started by: package.json ("npm start" / "npm run dev")
 *   Serves:     index.html, src/styles.css, src/detector.js, src/app.js
 * ============================================================================
 */
const express = require('express');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.static(__dirname, { dotfiles: 'ignore' }));

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get(['/scanner', '/scanner.html'], (_req, res) => {
  res.redirect('/index.html?mode=scanner');
});

app.listen(PORT, HOST, () => {
  console.log(`PhishGuard server running at http://${HOST}:${PORT}`);
});
