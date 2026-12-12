"use strict";

export {
	CheckJSON,
	Parse,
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
@throws  {Error}         On invalid JSON, duplicates, or invalid UTF-8.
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
@throws  {Error}         On invalid JSON, duplicates, or invalid UTF-8.
 */
function CheckJSON(text) {
	if (typeof text !== "string") {
		throw new TypeError("CheckJSON: text must be a string.");
	}
	const n = text.length;
	let i = 0;
	const stack = []; // Open containers: a Set of names for an object, null for an array.
	let state = "value"; // Next expected: "value", "key", or "after" a value.

	// fail throws a syntax error at the current position.
	const fail = (msg) => {
		throw new SyntaxError(`CheckJSON: ${msg} at position ${i}`);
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
	// close pops the container if the closing token matches.
	const close = (ch, isObj) => {
		if (stack.length === 0 || (stack[stack.length - 1] !== null) !== isObj) {
			fail(`unexpected ${ch}`);
		}
		stack.pop();
		i++;
		state = "after";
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
				throw new Error(`Coz: JSON duplicate field ${JSON.stringify(name)}`);
			}
			names.add(name);
			ws();
			if (text[i] !== ":") {
				fail("expected ':'");
			}
			i++;
			state = "value";
		} else if (state === "value") {
			const ch = text[i];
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
				state = "after";
			} else if (ch === "t") {
				lit("true");
				state = "after";
			} else if (ch === "f") {
				lit("false");
				state = "after";
			} else if (ch === "n") {
				lit("null");
				state = "after";
			} else {
				NumberRE.lastIndex = i;
				const m = NumberRE.exec(text);
				if (m === null) {
					fail(i >= n ? "unexpected end of JSON" : "invalid value");
				}
				i += m[0].length;
				state = "after";
			}
		} else { // "after"
			if (stack.length === 0) {
				if (i < n) {
					fail("invalid data after top-level value");
				}
				return;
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
