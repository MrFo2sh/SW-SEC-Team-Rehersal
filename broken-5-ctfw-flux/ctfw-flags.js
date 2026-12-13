'use strict';
// ctfw-flags.js — per-student flags for a CTF that runs behind CTF Watch. Drop-in, no dependencies.
//
// How it works (the full guide: docs/ctf-builder-flags.md in the ctf-watch repo):
//   - The Deployer gives every slot CTFW_FLAG_KEY (its CTF's key K_v) and FLAG_<id> (the CTF's shared flags).
//   - Watch strips any X-CTFW-* header a student sends, then adds, to every request of a signed-in student:
//       X-CTFW-Student: encodeURIComponent(rosterId)  X-CTFW-Ts: <ms>  X-CTFW-Sig: hex(HMAC(K_v, "v1|" + rosterId + "|" + ts))
//   - This module checks that signature and renders the student's own flag:
//       FLAG{<base>_<hex(HMAC(K_v, "v1|" + id + "|" + rosterId))[0:12]>}
//     Watch computes the same text, so it grades it as that student's flag and names the owner when a classmate
//     submits it (a "flag-shared" alert).
//   - No valid header (local run, no key): FLAG_<id> from the env, else the dev flag you pass in.
//
// Never send CTFW_FLAG_KEY or the X-CTFW-* request headers back to the client: with the key anyone can mint
// every student's flags.

const crypto = require('crypto');

const KEY = /^[0-9a-f]{32,128}$/i.test(process.env.CTFW_FLAG_KEY || '') ? process.env.CTFW_FLAG_KEY : '';
const MAX_SKEW_MS = 2 * 60 * 1000; // Watch signs each request; refuse a header older (or newer) than this

const hmacHex = (text) => crypto.createHmac('sha256', KEY).update(text).digest('hex');

/** The roster id Watch vouched for on this request, or null (no key, missing, stale or forged header). */
function studentOf(req) {
  if (!KEY) return null;
  const h = req.headers;
  const id = h['x-ctfw-student'];
  const ts = h['x-ctfw-ts'];
  const sig = h['x-ctfw-sig'];
  if (typeof id !== 'string' || typeof ts !== 'string' || typeof sig !== 'string') return null;
  if (!/^\d{1,16}$/.test(ts) || Math.abs(Date.now() - Number(ts)) > MAX_SKEW_MS) return null;
  let rosterId;
  try {
    rosterId = decodeURIComponent(id);
  } catch {
    return null;
  }
  if (!rosterId || rosterId.length > 200) return null;
  const want = Buffer.from(hmacHex(`v1|${rosterId}|${ts}`));
  const got = Buffer.from(sig.toLowerCase());
  return got.length === want.length && crypto.timingSafeEqual(got, want) ? rosterId : null;
}

/** The flag text for flag `id` (the `id` in the event file), base word `base`, for the student of `req`. */
function flagFor(req, id, base, devFlag) {
  const student = req.ctfwStudent !== undefined ? req.ctfwStudent : studentOf(req);
  if (student) return `FLAG{${base}_${hmacHex(`v1|${id}|${student}`).slice(0, 12)}}`;
  return process.env[`FLAG_${id}`] || devFlag;
}

/** Express/Connect middleware: sets req.ctfwStudent once per request (roster id or null). */
function middleware(req, _res, next) {
  req.ctfwStudent = studentOf(req);
  next();
}

module.exports = { studentOf, flagFor, middleware, enabled: !!KEY };
