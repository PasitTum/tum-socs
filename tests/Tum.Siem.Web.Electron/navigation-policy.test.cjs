// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Run with: npm run test:electron  (from Tum.Siem.Web; node --test, no extra dependencies)
const test = require('node:test');
const assert = require('node:assert/strict');
const { allowedOrigins, isNavigationAllowed, windowOpenDecision } = require('../../Tum.Siem.Web/electron/navigation-policy.cjs');

const origins = allowedOrigins('http://localhost:5173', 'http://localhost:5200');

test('navigation stays within the console origins', () => {
  assert.equal(isNavigationAllowed('http://localhost:5173/#/rules', origins), true);
  assert.equal(isNavigationAllowed('http://localhost:5200/api/status', origins), true);
});

test('file navigation is allowed only to the packaged console entry', () => {
  const entry = 'file:///opt/tum/resources/wwwroot/index.html';
  assert.equal(isNavigationAllowed(entry, origins, entry), true);
  assert.equal(isNavigationAllowed(entry + '#/rules', origins, entry), true);
  assert.equal(isNavigationAllowed(entry + '?tab=alerts', origins, entry), true);
  assert.equal(isNavigationAllowed('file:///tmp/untrusted.html', origins, entry), false);
  assert.equal(isNavigationAllowed('file:///opt/tum/resources/wwwroot/other.html', origins, entry), false);
  assert.equal(isNavigationAllowed('file://evil-host/opt/tum/resources/wwwroot/index.html', origins, entry), false);
  assert.equal(isNavigationAllowed(entry, origins), false);   // unpackaged: no local file is trusted
});

test('navigation to any other origin is blocked', () => {
  for (const url of [
    'https://attacker.example/phish',
    'http://localhost:5201/',          // different port is a different origin
    'http://127.0.0.1:5173/',          // different host spelling is a different origin
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'not a url',
  ]) {
    assert.equal(isNavigationAllowed(url, origins), false, url);
  }
});

test('window.open never creates a window; only https goes to the system browser', () => {
  assert.equal(windowOpenDecision('https://attack.mitre.org/techniques/T1110/'), 'external');
  assert.equal(windowOpenDecision('http://example.com/'), 'deny');
  assert.equal(windowOpenDecision('file:///etc/passwd'), 'deny');
  assert.equal(windowOpenDecision('javascript:alert(1)'), 'deny');
  assert.equal(windowOpenDecision('smb://host/share'), 'deny');
});
