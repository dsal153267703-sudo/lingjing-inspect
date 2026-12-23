/** Bounded single-turn JSON completion and connectivity probe for custom OpenAI-compatible gateways. */
import { lookup } from "node:dns/promises";
import { type RequestOptions as HttpRequestOptions, request as httpRequest } from "node:http";
import { type RequestOptions as HttpsRequestOptions, request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { z } from "zod";
import {
	loadModelLibrary,
	type ModelEntry,
	type ModelRole,
	resolveCompletionUrl,
	resolveModelAuthHeader,
	resolveRoleModel,
} from "./model-library.js";

export type { ModelRole } from "./model-library.js";
export interface CompletionOptions {
	signal?: AbortSignal;
	maxTokens?: number;
	/** Transient disconnect/5xx retry count per JSON attempt (default 2). */
	networkRetries?: number;
	/** Base backoff delay in ms between transient network retries (default 300). */
	retryDelayMs?: number;
}
export interface ModelConnectionResult {
	ok: boolean;
	status: number;
	latencyMs: number;
	resolvedUrl: string;
	preview?: string;
	error?: string;
}
export interface StructuredLlm {
	complete<T>(
		role: ModelRole,
		schema: z.ZodType<T>,
		systemPrompt: string,
		userPrompt: string,
		options?: CompletionOptions,
	): Promise<T>;
}

const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

function bareHost(hostname: string): string {
	return hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
}
function unwrapMappedIpv4(address: string): string {
	const host = bareHost(address);
	const dotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(host);
	if (dotted?.[1] && isIP(dotted[1]) === 4) return dotted[1];
	const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
	if (hex?.[1] && hex[2]) {
		const high = Number.parseInt(hex[1], 16);
		const low = Number.parseInt(hex[2], 16);
		return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
	}
	return host;
}
function isBlockedMetadataIp(address: string): boolean {
	const host = unwrapMappedIpv4(address);
	if (isIP(host) === 4) {
		const [first, second] = host.split(".").map(Number);
		return first === 0 || (first === 169 && second === 254) || host === "100.100.100.200";
	}
	if (isIP(host) === 6) {
		return host === "::" || host === "fd00:ec2::254" || /^fe[89ab]/.test(host);
	}
	return false;
}
function privateIp(address: string): boolean {
	const host = unwrapMappedIpv4(address);
	if (isBlockedMetadataIp(host)) return false;
	if (isIP(host) === 4) {
		const [first, second] = host.split(".").map(Number);
		return (
			first === 10 ||
			first === 127 ||
			(first === 172 && (second ?? 0) >= 16 && (second ?? 0) <= 31) ||
			(first === 192 && second === 168) ||
			(first === 100 && (second ?? 0) >= 64 && (second ?? 0) <= 127)
		);
	}
	if (isIP(host) === 6) return host === "::1" || /^(?:fc|fd)[0-9a-f:]*/.test(host);
	return false;
}
function redactSecret(text: string, secret: string | undefined): string {
	const trimmed = secret?.trim();
	if (!trimmed || trimmed.length < 4) return text;
	return text.replaceAll(trimmed, "[REDACTED]");
}
function controlledHost(hostname: string): boolean {
	const host = bareHost(hostname);
	if (isIP(host)) return privateIp(host);
	if (host === "localhost" || !host.includes(".") || /\.(?:internal|intranet|local|lan|corp|localhost)$/.test(host))
		return true;
	return (process.env.SENTINEL_PRIVATE_MODEL_HOSTS ?? "").split(",").some((item) => item.trim().toLowerCase() === host);
}
async function resolveTargetAddress(hostname: string): Promise<{ address: string; family: 4 | 6 }> {
	const host = bareHost(hostname);
	const strictPrivate = process.env.SENTINEL_STRICT_PRIVATE_MODEL === "1";
	if (strictPrivate && !controlledHost(host)) throw new Error("Model endpoint must be an internal host");
	const addresses = isIP(host)
		? [{ address: host, family: isIP(host) }]
		: await lookup(host, { all: true, verbatim: true });
	if (!addresses.length) throw new Error(`Unable to resolve model host: ${host}`);
	if (addresses.some(({ address }) => isBlockedMetadataIp(address)))
		throw new Error("Model endpoint cannot target link-local or cloud metadata addresses");
	if (strictPrivate && addresses.some(({ address }) => !privateIp(address)))
		throw new Error("Model endpoint resolved outside the private network");
	const first = addresses[0];
	if (!first || (first.family !== 4 && first.family !== 6)) throw new Error("Invalid model endpoint address family");
	return { address: first.address, family: first.family };
}

class ModelHttpError extends Error {
	readonly status: number;
	readonly detail: string;
	constructor(status: number, detail: string) {
		super(detail ? `Model HTTP ${status}: ${detail}` : `Model HTTP ${status}`);
		this.status = status;
		this.detail = detail;
	}
}

function summarizeErrorBody(raw: string): string {
	const clean = raw.replace(/\s+/g, " ").trim();
	if (!clean) return "";
	try {
		const parsed = JSON.parse(clean) as { error?: { message?: unknown } | string; message?: unknown };
		if (typeof parsed.error === "string" && parsed.error.trim()) return parsed.error.trim().slice(0, 240);
		if (parsed.error && typeof parsed.error === "object" && typeof parsed.error.message === "string")
			return parsed.error.message.trim().slice(0, 240);
		if (typeof parsed.message === "string" && parsed.message.trim()) return parsed.message.trim().slice(0, 240);
	} catch {
		/* Non-JSON error body. */
	}
	return clean.slice(0, 240);
}

function extractMessageText(reply: unknown): string | null {
	if (!reply || typeof reply !== "object") return null;
	const record = reply as Record<string, unknown>;
	if (typeof record.output_text === "string") return record.output_text;
	if (!Array.isArray(record.choices) || !record.choices.length) return null;
	const first = record.choices[0] as Record<string, unknown> | undefined;
	if (!first || typeof first !== "object") return null;
	if (typeof first.text === "string") return first.text;
	const message = first.message as Record<string, unknown> | undefined;
	if (!message || typeof message !== "object") return null;
	if (typeof message.content === "string") return message.content;
	if (Array.isArray(message.content)) {
		const joined = message.content
			.map((part) => {
				if (typeof part === "string") return part;
				if (part && typeof part === "object" && typeof (part as { text?: unknown }).text === "string")
					return (part as { text: string }).text;
				return "";
			})
			.join("")
			.trim();
		return joined || null;
	}
	return null;
}

function parseJsonReply(rawText: string): unknown {
	const trimmed = rawText.trim();
	if (!trimmed) return undefined;
	try {
		return JSON.parse(trimmed) as unknown;
	} catch {
		/* Try stripping markdown code fences or surrounding prose. */
	}
	const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
	if (fenced?.[1]) {
		try {
			return JSON.parse(fenced[1].trim()) as unknown;
		} catch {
			/* Fall through to brace scan. */
		}
	}
	const start = trimmed.indexOf("{");
	const end = trimmed.lastIndexOf("}");
	if (start >= 0 && end > start) {
		try {
			return JSON.parse(trimmed.slice(start, end + 1)) as unknown;
		} catch {
			return undefined;
		}
	}
	return undefined;
}

async function postJson(
	model: ModelEntry,
	body: object,
	signal: AbortSignal,
): Promise<{ status: number; resolvedUrl: string; data: unknown }> {
	const url = resolveCompletionUrl(model.baseUrl, model.urlMode);
	const target = await resolveTargetAddress(url.hostname);
	const payload = Buffer.from(JSON.stringify(body));
	if (payload.length > 1024 * 1024) throw new Error("Model request exceeds 1 MiB");
	const auth = resolveModelAuthHeader(model);
	const headers: Record<string, string | number> = {
		Host: url.host,
		"Content-Type": "application/json",
		"Content-Length": payload.length,
		...(auth ? { [auth[0]]: auth[1] } : {}),
	};
	const common: HttpRequestOptions = {
		method: "POST",
		hostname: target.address,
		port: Number(url.port) || (url.protocol === "https:" ? 443 : 80),
		path: `${url.pathname}${url.search}`,
		family: target.family,
		signal,
		headers,
	};
	const hostName = bareHost(url.hostname);
	const secure: HttpsRequestOptions = {
		...common,
		...(!isIP(hostName) ? { servername: hostName } : {}),
		...(model.caCertPem ? { ca: model.caCertPem } : {}),
	};
	return new Promise<{ status: number; resolvedUrl: string; data: unknown }>((resolve, reject) => {
		const request = url.protocol === "https:" ? httpsRequest(secure) : httpRequest(common);
		const fail = (error: unknown): void => {
			if (error instanceof Error && error.name === "AbortError") {
				reject(error);
				return;
			}
			const detail = redactSecret(error instanceof Error ? error.message : "connection failed", model.apiKey);
			reject(new Error(`Model request failed: ${detail}`));
		};
		request.once("error", fail);
		request.once("response", (response) => {
			const chunks: Buffer[] = [];
			let bytes = 0;
			response.on("data", (chunk: Buffer) => {
				bytes += chunk.length;
				if (bytes > MAX_RESPONSE_BYTES) response.destroy(new Error("Model response exceeds 4 MiB"));
				else chunks.push(chunk);
			});
			response.once("error", fail);
			response.once("end", () => {
				const rawText = Buffer.concat(chunks).toString("utf8");
				const status = response.statusCode ?? 0;
				if (status < 200 || status >= 300) {
					reject(new ModelHttpError(status, redactSecret(summarizeErrorBody(rawText), model.apiKey)));
					return;
				}
				try {
					resolve({ status, resolvedUrl: url.toString(), data: JSON.parse(rawText) as unknown });
				} catch {
					reject(new Error("Model returned invalid JSON"));
				}
			});
		});
		request.end(payload);
	});
}

/** Probe reachability and API key validity against any custom OpenAI-compatible model endpoint. */
export async function testModelConnection(model: ModelEntry, signal?: AbortSignal): Promise<ModelConnectionResult> {
	const started = Date.now();
	let resolvedUrl = model.baseUrl;
	try {
		resolvedUrl = resolveCompletionUrl(model.baseUrl, model.urlMode).toString();
	} catch (error) {
		return {
			ok: false,
			status: 0,
			latencyMs: Date.now() - started,
			resolvedUrl,
			error: error instanceof Error ? error.message : "Invalid model URL",
		};
	}
	const timeoutSignal = signal
		? AbortSignal.any([signal, AbortSignal.timeout(model.timeoutMs ?? 15_000)])
		: AbortSignal.timeout(model.timeoutMs ?? 15_000);
	try {
		const reply = await postJson(
			model,
			{
				model: model.modelId,
				messages: [{ role: "user", content: "Reply with OK" }],
				temperature: 0,
				max_tokens: 16,
			},
			timeoutSignal,
		);
		const text = extractMessageText(reply.data);
		const safePreview = text ? redactSecret(text.trim(), model.apiKey).slice(0, 120) : undefined;
		return {
			ok: true,
			status: reply.status,
			latencyMs: Date.now() - started,
			resolvedUrl: reply.resolvedUrl,
			...(safePreview ? { preview: safePreview } : {}),
		};
	} catch (error) {
		return {
			ok: false,
			status: error instanceof ModelHttpError ? error.status : 0,
			latencyMs: Date.now() - started,
			resolvedUrl,
			error: redactSecret(error instanceof Error ? error.message : "Connectivity check failed", model.apiKey),
		};
	}
}

const TRANSIENT_ERROR_CODES = new Set([
	"ECONNREFUSED",
	"ECONNRESET",
	"ETIMEDOUT",
	"EPIPE",
	"EAI_AGAIN",
	"ENOTFOUND",
	"EHOSTUNREACH",
	"ENETUNREACH",
	"UND_ERR_CONNECT_TIMEOUT",
	"UND_ERR_SOCKET",
]);

/**
 * Classify whether an error represents an intranet LLM outage / network drop / gateway timeout
 * (resumable from checkpoint) rather than a permanent schema, config, or authorization failure.
 */
export function isLlmTransientDisconnectError(error: unknown): boolean {
	if (!error) return false;
	if (error instanceof ModelHttpError) {
		return error.status === 408 || error.status === 429 || error.status >= 500;
	}
	if (error instanceof Error) {
		if (error.message.startsWith("No private model configured")) return false;
		if (error.message.startsWith("Invalid model")) return false;
		if (error.message.startsWith("Model JSON validation failed")) return false;
		if (error.name === "TimeoutError") return true;
		const code = (error as NodeJS.ErrnoException).code;
		if (typeof code === "string" && TRANSIENT_ERROR_CODES.has(code)) return true;
		return /ECONNREFUSED|ECONNRESET|ETIMEDOUT|EPIPE|EAI_AGAIN|ENOTFOUND|EHOSTUNREACH|ENETUNREACH|socket hang up|Model request failed:|Model returned invalid JSON|timed?\s*out|disconnected|offline|unavailable|bad gateway|gateway timeout|service unavailable|\b(?:408|429|502|503|504)\b/i.test(
			error.message,
		);
	}
	return false;
}

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
	if (ms <= 0) return;
	if (signal?.aborted) throw signal.reason ?? new Error("Aborted");
	await new Promise<void>((resolve, reject) => {
		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		const onAbort = () => {
			clearTimeout(timer);
			reject(signal?.reason ?? new Error("Aborted"));
		};
		signal?.addEventListener("abort", onAbort, { once: true });
	});
}

export class LlmClient implements StructuredLlm {
	readonly #dataDir: string;
	constructor(dataDir: string) {
		this.#dataDir = dataDir;
	}
	async complete<T>(
		role: ModelRole,
		schema: z.ZodType<T>,
		systemPrompt: string,
		userPrompt: string,
		options: CompletionOptions = {},
	): Promise<T> {
		if (!systemPrompt.trim() || !userPrompt.trim() || userPrompt.length > 150_000)
			throw new Error("Invalid model prompt");
		const model = resolveRoleModel(loadModelLibrary(this.#dataDir), role);
		if (!model) throw new Error(`No private model configured for ${role}`);
		const maxTokens = options.maxTokens ?? 8192;
		if (!Number.isSafeInteger(maxTokens) || maxTokens < 1 || maxTokens > 8192) throw new Error("Invalid maxTokens");
		const maxNetworkRetries = Math.min(Math.max(options.networkRetries ?? 2, 0), 5);
		const baseRetryDelayMs = Math.min(Math.max(options.retryDelayMs ?? 300, 0), 5000);
		const perRequestTimeoutMs = model.timeoutMs ?? 30_000;
		const postWithRetry = async (payload: object): Promise<unknown> => {
			let lastError: unknown;
			for (let netAttempt = 0; netAttempt <= maxNetworkRetries; netAttempt++) {
				options.signal?.throwIfAborted();
				const attemptSignal = options.signal
					? AbortSignal.any([options.signal, AbortSignal.timeout(perRequestTimeoutMs)])
					: AbortSignal.timeout(perRequestTimeoutMs);
				try {
					return (await postJson(model, payload, attemptSignal)).data;
				} catch (error) {
					lastError = error;
					if (options.signal?.aborted) throw error;
					if (netAttempt >= maxNetworkRetries || !isLlmTransientDisconnectError(error)) {
						throw error;
					}
					const delay = Math.min(baseRetryDelayMs * 2 ** netAttempt, 3000);
					await sleepWithAbort(delay, options.signal);
				}
			}
			throw lastError;
		};
		let failure = "";
		let useResponseFormat = true;
		for (let attempt = 0; attempt < 3; attempt++) {
			options.signal?.throwIfAborted();
			const body = {
				model: model.modelId,
				messages: [
					{
						role: "system",
						content: `${systemPrompt}${failure ? `\nYour prior JSON failed validation: ${failure}. Return one corrected JSON object, no prose.` : ""}`,
					},
					{ role: "user", content: userPrompt },
				],
				...(useResponseFormat ? { response_format: { type: "json_object" } } : {}),
				temperature: 0,
				max_tokens: maxTokens,
			};
			let replyData: unknown;
			try {
				replyData = await postWithRetry(body);
			} catch (error) {
				if (useResponseFormat && error instanceof ModelHttpError && error.status === 400) {
					useResponseFormat = false;
					replyData = await postWithRetry({
						model: model.modelId,
						messages: body.messages,
						temperature: 0,
						max_tokens: maxTokens,
					});
				} else {
					throw error;
				}
			}
			const rawText = extractMessageText(replyData);
			const value = rawText ? parseJsonReply(rawText) : undefined;
			const checked = schema.safeParse(value);
			if (checked.success) return checked.data;
			failure = checked.error.issues
				.map((issue) => `${issue.path.join(".")}: ${issue.message}`)
				.join("; ")
				.slice(0, 1024);
		}
		throw new Error(`Model JSON validation failed after two retries: ${failure}`);
	}
}
