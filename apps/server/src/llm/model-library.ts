/** Private OpenAI-compatible model routes for the four inspection roles. */
import { randomUUID, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

export const modelRoles = ["extractor", "matcher", "triage", "reporter"] as const;
export type ModelRole = (typeof modelRoles)[number];
const modelEntrySchema = z.strictObject({
	id: z.string().regex(/^[A-Za-z0-9_-]{1,80}$/),
	name: z.string().trim().min(1).max(128),
	baseUrl: z.string().url().max(2048),
	modelId: z.string().trim().min(1).max(256),
	apiKey: z.string().max(4096).optional(),
	caCertPem: z
		.string()
		.max(256 * 1024)
		.optional(),
	timeoutMs: z.number().int().min(1000).max(120_000).optional(),
});
const librarySchema = z.strictObject({
	version: z.literal(1),
	models: z.array(modelEntrySchema).max(50),
	roles: z.strictObject({
		extractor: z.string().nullable(),
		matcher: z.string().nullable(),
		triage: z.string().nullable(),
		reporter: z.string().nullable(),
	}),
});
export type ModelEntry = z.infer<typeof modelEntrySchema>;
export type ModelLibraryConfig = z.infer<typeof librarySchema>;
export type ModelLibraryView = Omit<ModelLibraryConfig, "models"> & {
	models: Array<Omit<ModelEntry, "apiKey" | "caCertPem"> & { hasApiKey: boolean; hasCustomCa: boolean }>;
};

export function modelLibraryPath(dataDir: string): string {
	return join(dataDir, "models.json");
}
export function emptyModelLibrary(): ModelLibraryConfig {
	return { version: 1, models: [], roles: { extractor: null, matcher: null, triage: null, reporter: null } };
}
function validateCa(pem: string): void {
	const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
	if (!blocks?.length || pem.replaceAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, "").trim())
		throw new Error("Custom model CA must contain only PEM certificates");
	for (const block of blocks) new X509Certificate(block);
}
function validateModelUrl(value: string): void {
	const url = new URL(value);
	if (!new Set(["http:", "https:"]).has(url.protocol) || url.username || url.password || url.hash || url.search)
		throw new Error("Model baseUrl must be an HTTP(S) URL without credentials, query or fragment");
	if (url.pathname.includes("..")) throw new Error("Model baseUrl path is invalid");
}
export function normalizeModelLibrary(value: unknown): ModelLibraryConfig {
	const library = librarySchema.parse(value);
	const ids = new Set<string>();
	for (const model of library.models) {
		if (ids.has(model.id)) throw new Error("Duplicate model ID");
		ids.add(model.id);
		validateModelUrl(model.baseUrl);
		if (model.caCertPem) validateCa(model.caCertPem);
	}
	for (const role of modelRoles) {
		const selected = library.roles[role];
		if (selected !== null && !ids.has(selected)) throw new Error(`Model role ${role} refers to an unknown model`);
	}
	return library;
}
export function loadModelLibrary(dataDir: string): ModelLibraryConfig {
	const path = modelLibraryPath(dataDir);
	if (!existsSync(path)) return emptyModelLibrary();
	const value: unknown = JSON.parse(readFileSync(path, "utf8"));
	return normalizeModelLibrary(value);
}
/** Atomic 0600 replacement; never write API keys to console responses or logs. */
export function saveModelLibrary(dataDir: string, config: ModelLibraryConfig): void {
	const valid = normalizeModelLibrary(config);
	mkdirSync(dataDir, { recursive: true, mode: 0o700 });
	const path = modelLibraryPath(dataDir);
	const temporary = `${path}.${randomUUID()}.tmp`;
	try {
		writeFileSync(temporary, `${JSON.stringify(valid, null, 2)}\n`, { flag: "wx", mode: 0o600 });
		chmodSync(temporary, 0o600);
		renameSync(temporary, path);
		chmodSync(path, 0o600);
	} catch (error) {
		try {
			unlinkSync(temporary);
		} catch {
			/* May not exist. */
		}
		throw error;
	}
}
export function resolveRoleModel(config: ModelLibraryConfig, role: ModelRole): ModelEntry | null {
	const id = config.roles[role];
	return id === null ? null : (config.models.find((entry) => entry.id === id) ?? null);
}
export function modelLibraryView(config: ModelLibraryConfig): ModelLibraryView {
	return {
		version: 1,
		roles: { ...config.roles },
		models: config.models.map(({ apiKey, caCertPem, ...model }) => ({
			...model,
			hasApiKey: !!apiKey,
			hasCustomCa: !!caCertPem,
		})),
	};
}
