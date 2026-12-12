// Tests that Parse rejects what Go Coz rejects and keeps what it allows.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as Coz from '../join.js';

// Inputs Go Coz's Unmarshal errors on (see TestJSONStrict in Coz's json_test.go).
const bad = {
	'duplicate': ['{"alg":"ES256","alg":"ES384"}', /duplicate field "alg"/],
	'duplicate escaped': ['{"alg":"ES256","\\u0061lg":"ES384"}', /duplicate field "alg"/],
	'duplicate nested': ['{"a":{"b":1,"b":2}}', /duplicate field "b"/],
	'duplicate in array': ['{"a":[1,{"b":1,"b":2}]}', /duplicate field "b"/],
	'raw lone surrogate value': ['{"a":"\ud800"}', /invalid UTF-8/],
	'raw lone surrogate name': ['{"\udc00":1}', /invalid UTF-8/],
	'escaped lone high surrogate': ['{"a":"\\ud800"}', /surrogate/],
	'escaped lone low surrogate': ['{"a":"\\udc00"}', /surrogate/],
	'trailing data': ['{"a":1} {"b":2}', /after top-level value/],
	'trailing comma': ['{"a":1,}', /SyntaxError|expected name/],
	'empty': ['', /end of JSON/],
};

test('Parse rejects what Go Coz rejects', () => {
	for (const [name, [input, re]] of Object.entries(bad)) {
		assert.throws(() => Coz.Parse(input), re, name);
	}
});

test('Parse allows unknown members, same names at different levels, and valid pairs', () => {
	const v = Coz.Parse('{"alg":"ES256","x":{"alg":1},"y":[{"alg":2}],"ALG":3,"e":"\\ud83d\\ude00😀"}');
	assert.equal(v.alg, 'ES256');
	assert.equal(v.x.alg, 1);
	assert.equal(v.e, '😀😀');
});

test('CheckJSON accepts deep nesting up to the Go limit and rejects beyond', () => {
	Coz.CheckJSON('['.repeat(10000) + ']'.repeat(10000));
	assert.throws(() => Coz.CheckJSON('['.repeat(10001)), /max depth/);
});
