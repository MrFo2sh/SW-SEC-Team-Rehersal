#!/usr/bin/env node
'use strict';
// Check a flag you found, and see your progress. No dependencies (Node 18+).
//
//   node check-flag.js nimbus 'FLAG{...}'     right or wrong for that app; a right one counts in your progress
//   node check-flag.js 'FLAG{...}'            right or wrong (the apps share their practice flags: not counted)
//   node check-flag.js --progress             your solved flags per app
//   node check-flag.js --reset                forget your progress
//
// flags.sha256.json holds only hashes: reading it gives nothing away. Your progress is kept in .progress.json next to
// this file (not part of the repository).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const HASHES = JSON.parse(fs.readFileSync(path.join(__dirname, 'flags.sha256.json'), 'utf8'));
const PROGRESS = path.join(__dirname, '.progress.json');
const APPS = Object.keys(HASHES);
const hash = (app, flag) => crypto.createHash('sha256').update(`${app}|${flag}`).digest('hex');

function load() {
  try {
    return JSON.parse(fs.readFileSync(PROGRESS, 'utf8'));
  } catch {
    return {};
  }
}
function show(done) {
  for (const app of APPS) {
    const got = Object.keys(done[app] || {}).length;
    const total = Object.keys(HASHES[app]).length;
    const ids = Object.keys(done[app] || {}).sort((a, b) => a - b).join(', ');
    console.log(`  ${app.padEnd(7)} ${String(got).padStart(2)}/${total}${ids ? `   flags: ${ids}` : ''}`);
  }
}

const args = process.argv.slice(2);
if (args[0] === '--progress') {
  show(load());
  process.exit(0);
}
if (args[0] === '--reset') {
  fs.rmSync(PROGRESS, { force: true });
  console.log('progress cleared');
  process.exit(0);
}
let apps = APPS;
if (args.length === 2) {
  if (!APPS.includes(args[0])) {
    console.error(`unknown app "${args[0]}": one of ${APPS.join(', ')}`);
    process.exit(2);
  }
  apps = [args.shift()];
}
const flag = String(args[0] || '').trim();
if (args.length !== 1 || !flag) {
  console.error("usage: node check-flag.js [app] 'FLAG{...}'   |   --progress   |   --reset");
  process.exit(2);
}
const idIn = (app) => Object.keys(HASHES[app]).find((k) => HASHES[app][k] === hash(app, flag));
if (apps.length > 1) {
  // run locally, the five apps share the same practice flags: name the app to count it
  const hit = APPS.map(idIn).find(Boolean);
  if (hit) {
    console.log(`correct: flag ${hit} of 15. To count it for an app: node check-flag.js <${APPS.join('|')}> '<the flag>'`);
    process.exit(0);
  }
}
for (const app of apps.length === 1 ? apps : []) {
  const id = idIn(app);
  if (!id) continue;
  const done = load();
  const again = !!(done[app] && done[app][id]);
  done[app] = { ...(done[app] || {}), [id]: done[app]?.[id] || new Date().toISOString() };
  fs.writeFileSync(PROGRESS, `${JSON.stringify(done, null, 1)}\n`);
  console.log(`correct: ${app} flag ${id} of ${Object.keys(HASHES[app]).length}${again ? ' (you had it already)' : ''}`);
  show(done);
  process.exit(0);
}
console.log(`not a flag${apps.length === 1 ? ` of ${apps[0]}` : ''}. Copy it exactly, FLAG{ and } included.`);
process.exit(1);
