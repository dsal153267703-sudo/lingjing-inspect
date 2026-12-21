/** Bounded, atomic import of a local JSON rule catalog carried in a ZIP. */
import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { createInspectionStore } from "../inspection-store.js";
import { openZip } from "./zip-utils.js";

const probeKey = z.enum([
	"process_cmdlines",
	"service_version",
	"config_grep",
	"port_listen_check",
	"software_inventory_search",
	"config_audit",
	"file_indicator_check",
]);
const rule = z.strictObject({
	id: z.string().regex(/^[A-Za-z0-9_.:-]{1,160}$/),
	category: z.string().trim().min(1).max(160),
	title: z.string().trim().min(1).max(256),
	description: z.string().trim().min(1).max(8192),
	probeKey: probeKey.nullable(),
	tags: z.array(z.string().trim().min(1).max(80)).max(32),
});
const document = z.strictObject({ version: z.literal(1), rules: z.array(rule).min(1).max(1000) });

export function importRuleBundle(
	db: DatabaseSync,
	bytes: Buffer,
): { sha256: string; count: number; duplicate: boolean } {
	if (bytes.length < 22 || bytes.length > 16 * 1024 * 1024) throw new Error("Invalid rule bundle size");
	const archive = openZip(bytes);
	let content: Buffer | null = null;
	let entries = 0;
	for (const entry of archive.entries) {
		entries++;
		if (entry.name !== "rules.json" || content !== null || entry.data.length > 4 * 1024 * 1024)
			throw new Error("Rule bundle must contain only one rules.json");
		content = entry.data;
	}
	if (entries !== 1 || archive.skipped.length || !content) throw new Error("Rule bundle contains invalid entries");
	const payload = document.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(content)) as unknown);
	const ids = new Set(payload.rules.map((entry) => entry.id));
	if (ids.size !== payload.rules.length) throw new Error("Rule bundle contains duplicate IDs");
	const digest = createHash("sha256").update(bytes).digest("hex");
	const store = createInspectionStore(db).rules;
	const existing = payload.rules.map((entry) => store.get(entry.id));
	if (
		existing.every((row, index) => {
			const entry = payload.rules[index];
			return (
				row &&
				entry &&
				row.category === entry.category &&
				row.title === entry.title &&
				row.description === entry.description &&
				row.probe_key === entry.probeKey &&
				row.tags === JSON.stringify(entry.tags)
			);
		})
	)
		return { sha256: digest, count: payload.rules.length, duplicate: true };
	if (existing.some(Boolean)) throw new Error("Rule ID already exists with different content");
	const now = Date.now();
	db.exec("BEGIN IMMEDIATE");
	try {
		for (const entry of payload.rules)
			store.create({
				id: entry.id,
				category: entry.category,
				title: entry.title,
				description: entry.description,
				probe_key: entry.probeKey,
				tags: JSON.stringify(entry.tags),
				created_at: now,
				updated_at: now,
			});
		db.exec("COMMIT");
	} catch (error) {
		db.exec("ROLLBACK");
		throw error;
	}
	return { sha256: digest, count: payload.rules.length, duplicate: false };
}
