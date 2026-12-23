const assert = require('assert');
const { analyzeUrl } = require('../analyzer.js');

function t(name, fn) { try { fn(); console.log('OK  ' + name); } catch (e) { console.log('FAIL ' + name); console.log(e && e.message); process.exitCode = 1; } }

t('valid https', function () {
  const r = analyzeUrl('https://example.com/path?q=1');
  assert.strictEqual(r.valid, true);
  assert.strictEqual(r.parts.scheme, 'https');
  assert.strictEqual(r.parts.host, 'example.com');
  assert.strictEqual(r.parts.registeredDomain, 'example.com');
  assert.strictEqual(r.parts.subdomains.length, 0);
});

t('tracking params detected', function () {
  const r = analyzeUrl('https://example.com/?utm_source=news&fbclid=abc&x=1');
  assert.strictEqual(r.trackingParams.length, 2);
  assert.strictEqual(r.parts.params.length, 3);
});

t('ip host high risk', function () {
  const r = analyzeUrl('http://192.168.1.1/login');
  assert.strictEqual(r.risk.level, 'alto');
  assert.ok(r.warnings.some(w => w.code === 'ip-host'));
  assert.ok(r.warnings.some(w => w.code === 'http'));
});

t('deceptive subdomain', function () {
  const r = analyzeUrl('https://paypal.com.evil.example/login');
  assert.strictEqual(r.risk.level, 'alto');
  assert.ok(r.warnings.some(w => w.code === 'deceptive-subdomain'));
  assert.strictEqual(r.parts.registeredDomain, 'evil.example');
  assert.ok(r.parts.registeredDomain.indexOf('example') !== -1);
});

t('redirect param destination', function () {
  const r = analyzeUrl('https://example.com/?redirect=https://evil.com/x');
  assert.strictEqual(r.redirectParams.length, 1);
  assert.strictEqual(r.destinations.length, 1);
  assert.ok(r.destinations[0].url.indexOf('evil.com') !== -1);
});

t('userinfo high risk', function () {
  const r = analyzeUrl('https://user:pass@example.com/');
  assert.strictEqual(r.risk.level, 'alto');
  assert.ok(r.warnings.some(w => w.code === 'userinfo'));
});

t('empty input', function () {
  const r = analyzeUrl('');
  assert.strictEqual(r.valid, false);
});

t('shortener', function () {
  const r = analyzeUrl('https://bit.ly/abc');
  assert.ok(r.warnings.some(w => w.code === 'shortener'));
});

t('suspicious tld', function () {
  const r = analyzeUrl('https://example.tk/');
  assert.ok(r.warnings.some(w => w.code === 'suspicious-tld'));
});

t('no scheme assumes https', function () {
  const r = analyzeUrl('example.com');
  assert.strictEqual(r.valid, true);
  assert.strictEqual(r.parts.scheme, 'https');
});

t('homograph cyrillic', function () {
  const r = analyzeUrl('https://раураl.com/');
  assert.strictEqual(r.risk.level, 'alto');
});

console.log('Done.');
