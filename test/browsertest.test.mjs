// Runs the BrowserTestJS suite (verifier/test_unit.js) in Node with node:test.
// Run with `npm test` or `node --test test/*.test.mjs`.  Requires Node 22+.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register } from 'node:module';

globalThis.window ??= globalThis; // cryptokey.js uses window.crypto.
register('./resolve.mjs', import.meta.url); // Test the source, not the built bundle.

const { TestBrowserJS } = await import('../verifier/test_unit.js');

for (const t of TestBrowserJS.TestsToRun) {
	test(t.name, async () => {
		const result = await t.func();
		// Same comparison as BrowserTestJS: strings are trimmed, otherwise loose equality.
		if (typeof t.golden === 'string') {
			assert.equal(String(result).trim(), t.golden.trim());
		} else {
			assert.ok(result == t.golden, `got ${result}, expected ${t.golden}`);
		}
	});
}
