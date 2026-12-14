"use strict";

import { CozError } from './errors.js';

export {
	CheckJSON,
	Parse,
	RawMembers,
	Compact,
}

// MaxDepth is the maximum JSON nesting depth, the same as Go's jsontext.
const MaxDepth = 10000;

// NumberRE matches a JSON number per RFC 8259 at the sticky position.
const NumberRE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/**
Parse strictly parses a JSON string like JSON.parse, but also throws on what Go
Coz rejects: duplicate names at any depth, lone surrogates (JS's invalid UTF-8)
raw or escaped, and data after the top level value. Unknown members are allowed.
Duplicates matter since JSON.parse silently keeps the last one.
@param   {string}  text  JSON text.
@returns {any}           The parsed value.
@throws  {CozError}      On invalid JSON, duplicates, or invalid UTF-8.
 */
function Parse(text) {
	CheckJSON(text);
	return JSON.parse(text);
}

/**
CheckJSON throws unless text is a single JSON value with no duplicate names at
any depth and no lone surrogates. Names are compared after unescaping, so
"a" and "\u0061" are duplicates.
@param   {string}  text  JSON text.
@returns {void}
@throws  {CozError}      On invalid JSON, duplicates, or invalid UTF-8.
 */
function CheckJSON(text) {
	scan(text);
}

/**
RawMembers strictly checks text like CheckJSON and returns the top level members
of the JSON object as a Map of unescaped name to the raw JSON text of its value,
exactly as written. Verify needs the raw bytes of `pay`, not a re-serialization.
@param   {string}  text  JSON object text.
@returns {Map<string,string>}
@throws  {CozError}      On invalid JSON, duplicates, invalid UTF-8, or a non object.
 */
function RawMembers(text) {
	const members = scan(text);
	if (members === null) {
		throw new CozError("NOT_OBJECT", "RawMembers: JSON value is not an object.");
	}
	return members;
}

/**
Compact removes the insignificant whitespace from valid JSON text, leaving
strings and numbers as written. Coz's `cad` is the digest of compact `pay`.
@param   {string}  text  Valid JSON text, e.g. from RawMembers.
@returns {string}
 */
function Compact(text) {
	let out = "";
	let start = 0; // Start of the pending run to keep.
	let inString = false;
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (inString) {
			if (c === "\\") {
				i++; // Skip the escaped character.
			} else if (c === '"') {
				inString = false;
			}
		} else if (c === '"') {
			inString = true;
		} else if (c === " " || c === "\t" || c === "\n" || c === "\r") {
			out += text.slice(start, i);
			start = i + 1;
		}
	}
	return out + text.slice(start);
}

/**
scan checks text as CheckJSON does. If text is an object, scan returns its top
level members as in RawMembers, otherwise null.
@param   {string}  text  JSON text.
@returns {Map<string,string>|null}
@throws  {CozError}      On invalid JSON, duplicates, or invalid UTF-8.
 */
function scan(text) {
	if (typeof text !== "string") {
		throw new TypeError("CheckJSON: text must be a string.");
	}
	const n = text.length;
	let i = 0;
	const isObject = /^[ \t\n\r]*\{/.test(text); // Root kind, for the return value.
	const stack = []; // Open containers: a Set of names for an object, null for an array.
	let state = "value"; // Next expected: "value", "key", or "after" a value.
	const members = new Map(); // Top level members of an object, name to raw value.
	let name1 = null; // Name of the top level member being read.
	let start1 = -1; // Start of that member's value.

	// fail throws a JSON error at the current position.
	const fail = (msg) => {
		throw new CozError("JSON", `CheckJSON: ${msg} at position ${i}`);
	};
	// ws skips JSON whitespace.
	const ws = () => {
		while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) {
			i++;
		}
	};
	// str reads the string at i and returns it unescaped.
	const str = () => {
		let out = "";
		i++; // Opening quote.
		for (;;) {
			if (i >= n) {
				fail("unterminated string");
			}
			const c = text.charCodeAt(i);
			if (c === 0x22) {
				i++;
				return out;
			}
			if (c < 0x20) {
				fail("control character in string");
			}
			if (c === 0x5c) {
				i++;
				const e = text[i];
				const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" }[e];
				if (simple !== undefined) {
					out += simple;
					i++;
				} else if (e === "u") {
					const u = hex4(i + 1);
					i += 5;
					if (u >= 0xdc00 && u <= 0xdfff) {
						fail("invalid surrogate pair");
					}
					if (u >= 0xd800 && u <= 0xdbff) {
						// A high surrogate must be followed by an escaped low one.
						const lo = text[i] === "\\" && text[i + 1] === "u" ? hex4(i + 2) : -1;
						if (lo < 0xdc00 || lo > 0xdfff) {
							fail("invalid surrogate pair");
						}
						i += 6;
						out += String.fromCharCode(u, lo);
					} else {
						out += String.fromCharCode(u);
					}
				} else {
					fail("invalid escape");
				}
				continue;
			}
			if (c >= 0xd800 && c <= 0xdfff) {
				// A raw surrogate is valid only as a high/low pair.
				const lo = text.charCodeAt(i + 1);
				if (c > 0xdbff || !(lo >= 0xdc00 && lo <= 0xdfff)) {
					fail("invalid UTF-8");
				}
				out += text[i] + text[i + 1];
				i += 2;
				continue;
			}
			out += text[i];
			i++;
		}
	};
	// hex4 returns the value of the four hex digits at p, or -1.
	const hex4 = (p) => {
		const h = text.slice(p, p + 4);
		return /^[0-9a-fA-F]{4}$/.test(h) ? parseInt(h, 16) : -1;
	};
	// lit consumes the literal word at i.
	const lit = (word) => {
		if (!text.startsWith(word, i)) {
			fail("invalid value");
		}
		i += word.length;
	};
	// done ends a value, recording it if it is a top level member.
	const done = () => {
		if (stack.length === 1 && name1 !== null) {
			members.set(name1, text.slice(start1, i));
			name1 = null;
		}
		state = "after";
	};
	// close pops the container if the closing token matches.
	const close = (ch, isObj) => {
		if (stack.length === 0 || (stack[stack.length - 1] !== null) !== isObj) {
			fail(`unexpected ${ch}`);
		}
		stack.pop();
		i++;
		done();
	};

	for (;;) {
		ws();
		if (state === "key") {
			if (text[i] !== '"') {
				fail("expected name");
			}
			const name = str();
			const names = stack[stack.length - 1];
			if (names.has(name)) {
				throw new CozError("DUPLICATE", `Coz: JSON duplicate field ${JSON.stringify(name)}`);
			}
			names.add(name);
			if (stack.length === 1) {
				name1 = name;
			}
			ws();
			if (text[i] !== ":") {
				fail("expected ':'");
			}
			i++;
			state = "value";
		} else if (state === "value") {
			const ch = text[i];
			if (name1 !== null && stack.length === 1) {
				start1 = i;
			}
			if (ch === "{" || ch === "[") {
				if (stack.length >= MaxDepth) {
					fail("exceeded max depth");
				}
				i++;
				ws();
				const isObj = ch === "{";
				if (text[i] === (isObj ? "}" : "]")) { // Empty container.
					stack.push(isObj ? new Set() : null);
					close(text[i], isObj);
					continue;
				}
				stack.push(isObj ? new Set() : null);
				state = isObj ? "key" : "value";
			} else if (ch === '"') {
				str();
				done();
			} else if (ch === "t") {
				lit("true");
				done();
			} else if (ch === "f") {
				lit("false");
				done();
			} else if (ch === "n") {
				lit("null");
				done();
			} else {
				NumberRE.lastIndex = i;
				const m = NumberRE.exec(text);
				if (m === null) {
					fail(i >= n ? "unexpected end of JSON" : "invalid value");
				}
				i += m[0].length;
				done();
			}
		} else { // "after"
			if (stack.length === 0) {
				if (i < n) {
					fail("invalid data after top-level value");
				}
				return isObject ? members : null;
			}
			const top = stack[stack.length - 1];
			const ch = text[i];
			if (ch === ",") {
				i++;
				state = top === null ? "value" : "key";
			} else if (ch === "}" || ch === "]") {
				close(ch, ch === "}");
			} else {
				fail(i >= n ? "unexpected end of JSON" : "expected ',' or closing bracket");
			}
		}
	}
}
