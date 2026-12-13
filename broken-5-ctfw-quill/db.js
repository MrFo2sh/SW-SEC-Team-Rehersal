'use strict';
// db.js — seed + SQLite (sql.js) for the rehearsal lab. Passwords stored as md5(PEPPER + password).
const crypto = require('crypto');
const initSqlJs = require('sql.js');
const { PASSWORD_PEPPER } = require('./config');
const { ACCOUNTS } = require('./brand');

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
const hash = (pw) => md5(PASSWORD_PEPPER + pw);

const BLOB_CAP = 1024;
const blobLen = (n) => Math.max(0, Math.min(Math.trunc(Number(n)) || 0, BLOB_CAP));

// 15 flags (ids 1..15). Behind CTF Watch each student gets FLAG{<base>_<12 hex>}.
const FLAG_DEFS = {
  F1: { id: 1, base: 'recon_api_docs', dev: 'FLAG{recon_api_docs}' },
  F2: { id: 2, base: 'auth_bruteforce_foothold', dev: 'FLAG{auth_bruteforce_foothold}' },
  F3: { id: 3, base: 'authz_idor_user_api', dev: 'FLAG{authz_idor_user_api}' },
  F4: { id: 4, base: 'authz_broken_function_level', dev: 'FLAG{authz_broken_function_level}' },
  F5: { id: 5, base: 'misconfig_debug_endpoint', dev: 'FLAG{misconfig_debug_endpoint}' },
  F6: { id: 6, base: 'recon_file_index', dev: 'FLAG{recon_file_index}' },
  F7: { id: 7, base: 'misconfig_exposed_config', dev: 'FLAG{misconfig_exposed_config}' },
  F8: { id: 8, base: 'crypto_jwt_forge_admin', dev: 'FLAG{crypto_jwt_forge_admin}' },
  F9: { id: 9, base: 'sqli_user_table_dump', dev: 'FLAG{sqli_user_table_dump}' },
  F10: { id: 10, base: 'crypto_weak_hash_cracked', dev: 'FLAG{crypto_weak_hash_cracked}' },
  F11: { id: 11, base: 'binary_strings_flag', dev: 'FLAG{binary_strings_flag}' },
  F12: { id: 12, base: 'binary_internal_token', dev: 'FLAG{binary_internal_token}' },
  F13: { id: 13, base: 'binary_service_account', dev: 'FLAG{binary_service_account}' },
  F14: { id: 14, base: 'authz_idor_notes', dev: 'FLAG{authz_idor_notes}' },
  F15: { id: 15, base: 'misconfig_backup_sql', dev: 'FLAG{misconfig_backup_sql}' },
};

function seedUsers() {
  return ACCOUNTS.map((a) => ({
    id: a.id, username: a.username, passwordMd5: hash(a.password), role: a.role,
    email: a.email, displayName: a.displayName,
  }));
}

function loadSql() { return initSqlJs(); }
function buildSqlDb(SQL, f9) {
  const db = new SQL.Database();
  db.create_function('randomblob', (n) => crypto.randomBytes(Math.max(1, blobLen(n))));
  db.create_function('zeroblob', (n) => new Uint8Array(blobLen(n)));
  db.run(
    'CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_md5 TEXT, role TEXT, email TEXT, display_name TEXT);' +
    'CREATE TABLE secrets (id INTEGER PRIMARY KEY, label TEXT, value TEXT);'
  );
  const insU = db.prepare('INSERT INTO users VALUES (?,?,?,?,?,?)');
  for (const u of seedUsers()) insU.run([u.id, u.username, u.passwordMd5, u.role, u.email, u.displayName]);
  insU.free();
  const insS = db.prepare('INSERT INTO secrets VALUES (?,?,?)');
  insS.run([1, 'platform_signing_key', 'nb_live_sk_9f2a7c1e4b8d55']);
  insS.run([2, 'flag', f9]);
  insS.free();
  return db;
}

module.exports = { FLAG_DEFS, seedUsers, loadSql, buildSqlDb, hash, md5 };
