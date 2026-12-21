/** Flexible OpenAI-compatible model routes for the four inspection roles. */
import { randomUUID, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

export const modelRoles = ["extractor", "matcher", "triage", "reporter"] as const;
export type ModelRole = (typeof modelRoles)[number];
export const urlModes = ["auto", "exact"] as const;
export type ModelUrlMode = (typeof urlModes)[number];

const authHeaderRegex = /^[A-Za-z0-9-]{1,64}$/;
const modelEntrySchema = z.strictObject({
	id: z.string().regex(/^[A-Za-z0-9_-]{1,80}$/),
	name: z.string().trim().min(1).max(128),
	baseUrl: z.string().trim().url().max(2048),
	urlMode: z.enum(urlModes).optional(),
	modelId: z.string().trim().min(1).max(256),
	apiKey: z.string().max(4096).optional(),
	authHeader: z.string().trim().regex(authHeaderRegex).optional(),
	authPrefix: z
		.string()
		.max(64)
		.refine((value) => !/[\r\n]/.test(value), "Auth prefix cannot contain line breaks")
		.optional(),
	caCertPem: z
		.string()
		.max(256 * 1024)
		.optional(),
	timeoutMs: z.number().int().min(1000).max(120_000).optional(),
});
const incomingModelEntrySchema = modelEntrySchema.extend({
	preserveApiKey: z.boolean().optional(),
	preserveCaCert: z.boolean().optional(),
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
const incomingLibrarySchema = z.strictObject({
	version: z.literal(1),
	models: z.array(incomingModelEntrySchema).max(50),
	roles: librarySchema.shape.roles,
});

export type ModelEntry = z.infer<typeof modelEntrySchema>;
export type IncomingModelEntry = z.infer<typeof incomingModelEntrySchema>;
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
export function validateModelCa(pem: string): void {
	const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
	if (!blocks?.length || pem.replaceAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, "").trim())
		throw new Error("Custom model CA must contain only PEM certificates");
	for (const block of blocks) new X509Certificate(block);
}
export function validateModelUrl(value: string): void {
	const url = new URL(value);
	if (!new Set(["http:", "https:"]).has(url.protocol) || url.username || url.password || url.hash)
		throw new Error("Model baseUrl must be an HTTP(S) URL without embedded credentials or fragment");
	if (url.pathname.includes("..")) throw new Error("Model baseUrl path is invalid");
}
/**
 * Resolve final chat-completions URL:
 * - "exact": use custom baseUrl verbatim (path + query string preserved).
 * - "auto" (default): keep /chat/completions, /completions, /responses; append /chat/completions
 *   for versioned or custom base paths (e.g. /v1, /api/v3, /api/paas/v4, /compatible-mode/v1);
 *   append /v1/chat/completions only for bare host roots ("/").
 */
export function resolveCompletionUrl(baseUrl: string, urlMode: ModelUrlMode = "auto"): URL {
	validateModelUrl(baseUrl);
	const url = new URL(baseUrl);
	if (urlMode === "exact") return url;
	const path = url.pathname.replace(/\/+$/, "");
	if (/\/(?:chat\/completions|completions|responses)$/i.test(path)) {
		url.pathname = path;
	} else if (!path) {
		url.pathname = "/v1/chat/completions";
	} else {
		url.pathname = `${path}/chat/completions`;
	}
	return url;
}
/**
 * Build custom HTTP authentication header for any API key format:
 * - Supports custom header name (default "Authorization", e.g. "api-key", "X-API-Key").
 * - Supports custom prefix ("Bearer", "", or any custom scheme).
 * - Avoids double-prefixing when the user pastes a key already starting with that prefix.
 */
export function resolveModelAuthHeader(
	model: Pick<ModelEntry, "apiKey" | "authHeader" | "authPrefix">,
): [string, string] | null {
	const key = model.apiKey?.trim();
	if (!key) return null;
	if (/[\r\n]/.test(key)) throw new Error("API key cannot contain line breaks");
	const header = model.authHeader?.trim() || "Authorization";
	if (!authHeaderRegex.test(header)) throw new Error("Invalid auth header name");
	const defaultPrefix = header.toLowerCase() === "authorization" ? "Bearer" : "";
	const prefix = model.authPrefix !== undefined ? model.authPrefix.trim() : defaultPrefix;
	if (!prefix) return [header, key];
	if (key.toLowerCase().startsWith(`${prefix.toLowerCase()} `)) return [header, key];
	return [header, `${prefix} ${key}`];
}
export function normalizeModelEntry(value: unknown): ModelEntry {
	const model = modelEntrySchema.parse(value);
	validateModelUrl(model.baseUrl);
	if (model.apiKey && /[\r\n]/.test(model.apiKey)) throw new Error("API key cannot contain line breaks");
	if (model.caCertPem) validateModelCa(model.caCertPem);
	return model;
}
export function normalizeModelLibrary(value: unknown): ModelLibraryConfig {
	const library = librarySchema.parse(value);
	const ids = new Set<string>();
	for (const model of library.models) {
		if (ids.has(model.id)) throw new Error("Duplicate model ID");
		ids.add(model.id);
		validateModelUrl(model.baseUrl);
		if (model.apiKey && /[\r\n]/.test(model.apiKey)) throw new Error("API key cannot contain line breaks");
		if (model.caCertPem) validateModelCa(model.caCertPem);
	}
	for (const role of modelRoles) {
		const selected = library.roles[role];
		if (selected !== null && !ids.has(selected)) throw new Error(`Model role ${role} refers to an unknown model`);
	}
	return library;
}
function sameUrlOrigin(left: string, right: string): boolean {
	try {
		return new URL(left).origin === new URL(right).origin;
	} catch {
		return false;
	}
}
/** Merge optional secret preservation flags against existing on-disk config before atomic save. */
export function resolveIncomingModelLibrary(value: unknown, existing: ModelLibraryConfig): ModelLibraryConfig {
	const incoming = incomingLibrarySchema.parse(value);
	const existingById = new Map(existing.models.map((entry) => [entry.id, entry]));
	const mergedModels: ModelEntry[] = incoming.models.map(({ preserveApiKey, preserveCaCert, ...entry }) => {
		const prior = existingById.get(entry.id);
		if (entry.apiKey === undefined && preserveApiKey) {
			if (!prior) {
				throw new Error("未找到可沿用密钥的原模型配置，请重新填写密钥");
			}
			if (prior.apiKey && !sameUrlOrigin(entry.baseUrl, prior.baseUrl)) {
				throw new Error("修改模型服务地址源站后不可沿用原密钥，请重新填写密钥");
			}
		}
		const apiKey = entry.apiKey !== undefined ? entry.apiKey : preserveApiKey ? prior?.apiKey : undefined;
		const caCertPem = entry.caCertPem !== undefined ? entry.caCertPem : preserveCaCert ? prior?.caCertPem : undefined;
		return {
			...entry,
			...(apiKey ? { apiKey } : {}),
			...(caCertPem ? { caCertPem } : {}),
		};
	});
	return normalizeModelLibrary({ version: 1, models: mergedModels, roles: incoming.roles });
}
export function resolveIncomingModelEntry(
	value: unknown,
	existing: ModelLibraryConfig,
	fallbackId?: string,
): ModelEntry {
	const { preserveApiKey, preserveCaCert, ...entry } = incomingModelEntrySchema.parse(value);
	const prior = existing.models.find((item) => item.id === (fallbackId ?? entry.id));
	if (entry.apiKey === undefined && preserveApiKey) {
		if (!prior) {
			throw new Error("未找到可沿用密钥的原模型配置，请重新填写密钥");
		}
		if (prior.apiKey && !sameUrlOrigin(entry.baseUrl, prior.baseUrl)) {
			throw new Error("修改模型服务地址源站后不可沿用原密钥，请重新填写密钥");
		}
	}
	const apiKey = entry.apiKey !== undefined ? entry.apiKey : preserveApiKey ? prior?.apiKey : undefined;
	const caCertPem = entry.caCertPem !== undefined ? entry.caCertPem : preserveCaCert ? prior?.caCertPem : undefined;
	return normalizeModelEntry({
		...entry,
		...(apiKey ? { apiKey } : {}),
		...(caCertPem ? { caCertPem } : {}),
	});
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
