// ControllaLink - account locale opzionale.
// Le password vengono salvate SOLO come hash (PBKDF2-SHA256 con salt casuale).
// Nessuna chiave o segreto nel codice del browser.
(function (root) {
  'use strict';

  var STORAGE_KEY = 'controllalink_users';
  var SESSION_KEY = 'controllalink_session';
  var ITERATIONS = 100000;

  function b64(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function unb64(str) {
    var s = atob(str);
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function getUsers() {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'); } catch (e) { return {}; }
  }
  function setUsers(u) { localStorage.setItem(STORAGE_KEY, JSON.stringify(u)); }

  function randomSalt() {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return b;
  }

  async function deriveHash(password, salt) {
    var enc = new TextEncoder();
    var keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: ITERATIONS, hash: 'SHA-256' },
      keyMaterial,
      256
    );
    return new Uint8Array(bits);
  }

  async function register(username, password) {
    username = String(username || '').trim();
    if (!username || username.length < 2) return { ok: false, error: 'Nome utente troppo corto.' };
    if (String(password || '').length < 6) return { ok: false, error: 'Password di almeno 6 caratteri.' };
    var users = getUsers();
    if (users[username]) return { ok: false, error: 'Nome utente già esistente.' };
    var salt = randomSalt();
    var hash = await deriveHash(password, salt);
    users[username] = { salt: b64(salt), hash: b64(hash), iterations: ITERATIONS, created: Date.now() };
    setUsers(users);
    sessionStorage.setItem(SESSION_KEY, username);
    return { ok: true };
  }

  async function login(username, password) {
    username = String(username || '').trim();
    var users = getUsers();
    var u = users[username];
    if (!u) return { ok: false, error: 'Utente non trovato.' };
    var salt = unb64(u.salt);
    var hash = await deriveHash(password, salt);
    if (b64(hash) !== u.hash) return { ok: false, error: 'Password errata.' };
    sessionStorage.setItem(SESSION_KEY, username);
    return { ok: true };
  }

  function logout() { sessionStorage.removeItem(SESSION_KEY); }

  function currentUser() { return sessionStorage.getItem(SESSION_KEY); }

  function hasUsers() { return Object.keys(getUsers()).length > 0; }

  async function changePassword(username, oldPw, newPw) {
    var users = getUsers();
    var u = users[username];
    if (!u) return { ok: false, error: 'Utente non trovato.' };
    var salt = unb64(u.salt);
    var hash = await deriveHash(oldPw, salt);
    if (b64(hash) !== u.hash) return { ok: false, error: 'Password attuale errata.' };
    if (String(newPw || '').length < 6) return { ok: false, error: 'Nuova password di almeno 6 caratteri.' };
    var newSalt = randomSalt();
    var newHash = await deriveHash(newPw, newSalt);
    users[username] = { salt: b64(newSalt), hash: b64(newHash), iterations: ITERATIONS, created: u.created };
    setUsers(users);
    return { ok: true };
  }

  var api = { register: register, login: login, logout: logout, currentUser: currentUser, hasUsers: hasUsers, changePassword: changePassword };
  if (root) root.ControllaLinkAccount = api;
})(typeof window !== 'undefined' ? window : null);
