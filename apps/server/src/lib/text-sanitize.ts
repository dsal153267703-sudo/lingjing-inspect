/** Shared identifier, plain-object, control-character, and spreadsheet cell sanitization helpers. */

export const SAFE_ID_REGEX = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Rejects ASCII control characters except TAB (9), LF (10), and CR (13). */
export function hasUnsafeControlChar(value: string): boolean {
	for (let i = 0; i < value.length; i += 1) {
		const code = value.charCodeAt(i);
		if ((code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127) return true;
	}
	return false;
}

/** Replaces all ASCII control characters (<32 or 127) with spaces (single-line cell / display sanitization). */
export function stripAllControls(value: string): string {
	return [...value]
		.map((character) => (character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127 ? " " : character))
		.join("");
}

/** Preserves TAB/LF/CR while stripping unsafe ASCII control characters (and optional ANSI escape sequences). */
export function stripUnsafeControls(value: string, stripAnsi = false): string {
	let source = value;
	if (stripAnsi) {
		let cleaned = "";
		for (let i = 0; i < source.length; i += 1) {
			if (source.charCodeAt(i) === 27 && source[i + 1] === "[") {
				i += 2;
				while (i < source.length) {
					const code = source.charCodeAt(i);
					if (code >= 0x40 && code <= 0x7e) break;
					i += 1;
				}
				continue;
			}
			cleaned += source[i] ?? "";
		}
		source = cleaned;
	}
	let out = "";
	for (let i = 0; i < source.length; i += 1) {
		const code = source.charCodeAt(i);
		if ((code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127) continue;
		out += source[i] ?? "";
	}
	return out;
}

/** Sanitizes spreadsheet cells against control chars and formula injection (=, +, -, @). */
export function safeSpreadsheetCell(value: string, max = 2048): string {
	const bounded = stripAllControls(value).slice(0, max);
	return /^\s*[=+\-@]/.test(bounded) ? `'${bounded}` : bounded;
}
