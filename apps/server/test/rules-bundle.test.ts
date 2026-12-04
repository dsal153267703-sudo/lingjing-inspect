import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { importRuleBundle } from "../src/agents/rules-bundle.js";
import { openDatabase } from "../src/db.js";
import { createInspectionStore } from "../src/inspection-store.js";

interface Entry {
	name: string;
	text: string;
}
function crc32(bytes: Buffer): number {
	let crc = 0xffffffff;
	for (const byte of bytes) {
		crc ^= byte;
		for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
	}
	return (crc ^ 0xffffffff) >>> 0;
}
/** In-memory, stored ZIP fixture with standard local/central directory and CRC-32. */
function zip(entries: Entry[]): Buffer {
	const local: Buffer[] = [];
	const central: Buffer[] = [];
	let offset = 0;
	for (const entry of entries) {
		const name = Buffer.from(entry.name, "utf8");
		const payload = Buffer.from(entry.text, "utf8");
		const checksum = crc32(payload);
		const header = Buffer.alloc(30);
		header.writeUInt32LE(0x04034b50, 0);
		header.writeUInt16LE(20, 4);
		header.writeUInt32LE(checksum, 14);
		header.writeUInt32LE(payload.length, 18);
		header.writeUInt32LE(payload.length, 22);
		header.writeUInt16LE(name.length, 26);
		local.push(header, name, payload);
		const directory = Buffer.alloc(46);
		directory.writeUInt32LE(0x02014b50, 0);
		directory.writeUInt16LE(20, 4);
		directory.writeUInt16LE(20, 6);
		directory.writeUInt32LE(checksum, 16);
		directory.writeUInt32LE(payload.length, 20);
		directory.writeUInt32LE(payload.length, 24);
		directory.writeUInt16LE(name.length, 28);
		directory.writeUInt32LE(offset, 42);
		central.push(directory, name);
		offset += header.length + name.length + payload.length;
	}
	const centralSize = central.reduce((sum, part) => sum + part.length, 0);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralSize, 12);
	eocd.writeUInt32LE(offset, 16);
	return Buffer.concat([...local, ...central, eocd]);
}
function rule(id: string, title = id) {
	return {
		id,
		category: "baseline",
		title,
		description: "Read-only check",
		probeKey: "service_version",
		tags: ["offline"],
	};
}
function bundle(rules: unknown[]): Buffer {
	return zip([{ name: "rules.json", text: JSON.stringify({ version: 1, rules }) }]);
}

describe("offline rule ZIP bundle", () => {
	it("imports exactly one rules.json and reports SHA-256 and idempotent duplicate", () => {
		const db = openDatabase(":memory:");
		try {
			const bytes = bundle([rule("rule-a"), rule("rule-b")]);
			expect(importRuleBundle(db, bytes)).toEqual({
				sha256: createHash("sha256").update(bytes).digest("hex"),
				count: 2,
				duplicate: false,
			});
			expect(importRuleBundle(db, bytes)).toMatchObject({ count: 2, duplicate: true });
			const rows = createInspectionStore(db).rules.list({ limit: 20 });
			expect(rows.map((row) => row.id).sort()).toEqual(["rule-a", "rule-b"]);
			expect(rows[0]?.probe_key).toBe("service_version");
		} finally {
			db.close();
		}
	});

	it("rejects extra, nested, or repeated rules.json entries without importing anything", () => {
		const db = openDatabase(":memory:");
		try {
			const content = JSON.stringify({ version: 1, rules: [rule("rule-a")] });
			for (const entries of [
				[
					{ name: "rules.json", text: content },
					{ name: "README.txt", text: "harmless" },
				],
				[
					{ name: "rules.json", text: content },
					{ name: "rules.json", text: content },
				],
				[{ name: "catalog/rules.json", text: content }],
			])
				expect(() => importRuleBundle(db, zip(entries))).toThrow();
			expect(createInspectionStore(db).rules.list()).toHaveLength(0);
		} finally {
			db.close();
		}
	});

	it("rejects duplicate IDs and conflicting existing rule content without partial updates", () => {
		const db = openDatabase(":memory:");
		try {
			expect(() => importRuleBundle(db, bundle([rule("same"), rule("same")]))).toThrow("duplicate IDs");
			const original = importRuleBundle(db, bundle([rule("same", "original")]));
			expect(original.duplicate).toBe(false);
			expect(() => importRuleBundle(db, bundle([rule("same", "changed"), rule("new")]))).toThrow("different content");
			const store = createInspectionStore(db).rules;
			expect(store.get("same")?.title).toBe("original");
			expect(store.get("new")).toBeUndefined();
		} finally {
			db.close();
		}
	});

	it("rejects a bad second item before writes and rolls back an insertion failure inside the transaction", () => {
		const db = openDatabase(":memory:");
		try {
			expect(() => importRuleBundle(db, bundle([rule("good"), { ...rule("bad"), probeKey: "shell_exec" }]))).toThrow();
			expect(createInspectionStore(db).rules.list()).toHaveLength(0);
			db.exec(
				"CREATE TRIGGER reject_bad_rule BEFORE INSERT ON check_rules WHEN NEW.id = 'bad' BEGIN SELECT RAISE(ABORT, 'fixture reject'); END",
			);
			expect(() => importRuleBundle(db, bundle([rule("good"), rule("bad")]))).toThrow("fixture reject");
			expect(createInspectionStore(db).rules.list()).toHaveLength(0);
		} finally {
			db.close();
		}
	});
});
