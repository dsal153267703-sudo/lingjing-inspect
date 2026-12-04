/** Bounded single-turn JSON completion against private OpenAI-compatible gateways. */
import { lookup } from "node:dns/promises";
import { type RequestOptions as HttpRequestOptions, request as httpRequest } from "node:http";
import { type RequestOptions as HttpsRequestOptions, request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { z } from "zod";
import { loadModelLibrary, type ModelEntry, type ModelRole, resolveRoleModel } from "./model-library.js";

export type { ModelRole } from "./model-library.js";
export interface CompletionOptions {
	signal?: AbortSignal;
	maxTokens?: number;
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
const replySchema = z.object({ choices: z.array(z.object({ message: z.object({ content: z.string() }) })).min(1) });

function bareHost(hostname: string): string {
	return hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
}
function privateIp(address: string): boolean {
	const host = bareHost(address);
	if (isIP(host) === 4) {
		const [first, second] = host.split(".").map(Number);
		return (
			first === 10 ||
			first === 127 ||
			first === 0 ||
			(first === 172 && (second ?? 0) >= 16 && (second ?? 0) <= 31) ||
			(first === 192 && second === 168) ||
			(first === 169 && second === 254) ||
			(first === 100 && (second ?? 0) >= 64 && (second ?? 0) <= 127)
		);
	}
	if (isIP(host) === 6) return host === "::1" || /^(?:fc|fd|fe[89ab])[0-9a-f:]*/.test(host);
	return false;
}
function controlledHost(hostname: string): boolean {
	const host = bareHost(hostname);
	if (isIP(host)) return privateIp(host);
	if (host === "localhost" || !host.includes(".") || /\.(?:internal|intranet|local|lan|corp|localhost)$/.test(host))
		return true;
	return (process.env.SENTINEL_PRIVATE_MODEL_HOSTS ?? "").split(",").some((item) => item.trim().toLowerCase() === host);
}
async function pinnedAddress(hostname: string): Promise<{ address: string; family: 4 | 6 }> {
	const host = bareHost(hostname);
	if (!controlledHost(host)) throw new Error("Model endpoint must be an internal host");
	const addresses = isIP(host)
		? [{ address: host, family: isIP(host) }]
		: await lookup(host, { all: true, verbatim: true });
	if (!addresses.length || addresses.some(({ address }) => !privateIp(address)))
		throw new Error("Model endpoint resolved outside the private network");
	const first = addresses[0];
	if (!first || (first.family !== 4 && first.family !== 6)) throw new Error("Invalid model endpoint address family");
	return { address: first.address, family: first.family };
}
function completionUrl(baseUrl: string): URL {
	const url = new URL(baseUrl);
	if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Invalid model endpoint protocol");
	const path = url.pathname.replace(/\/+$/, "");
	url.pathname = path.endsWith("/chat/completions")
		? path
		: path.endsWith("/v1")
			? `${path}/chat/completions`
			: `${path}/v1/chat/completions`;
	return url;
}
async function postJson(model: ModelEntry, body: object, signal: AbortSignal): Promise<unknown> {
	const url = completionUrl(model.baseUrl);
	const target = await pinnedAddress(url.hostname);
	const payload = Buffer.from(JSON.stringify(body));
	if (payload.length > 1024 * 1024) throw new Error("Model request exceeds 1 MiB");
	const common: HttpRequestOptions = {
		method: "POST",
		hostname: target.address,
		port: Number(url.port) || (url.protocol === "https:" ? 443 : 80),
		path: `${url.pathname}${url.search}`,
		family: target.family,
		signal,
		headers: {
			Host: url.host,
			"Content-Type": "application/json",
			"Content-Length": payload.length,
			...(model.apiKey ? { Authorization: `Bearer ${model.apiKey}` } : {}),
		},
	};
	const secure: HttpsRequestOptions = {
		...common,
		servername: bareHost(url.hostname),
		...(model.caCertPem ? { ca: model.caCertPem } : {}),
	};
	return new Promise<unknown>((resolve, reject) => {
		const request = url.protocol === "https:" ? httpsRequest(secure) : httpRequest(common);
		const fail = (error: unknown): void =>
			reject(error instanceof Error && error.name === "AbortError" ? error : new Error("Private model request failed"));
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
				if (response.statusCode !== 200) {
					reject(new Error(`Private model HTTP ${response.statusCode ?? 0}`));
					return;
				}
				try {
					resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown);
				} catch {
					reject(new Error("Private model returned invalid JSON"));
				}
			});
		});
		request.end(payload);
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
		const signal = options.signal
			? AbortSignal.any([options.signal, AbortSignal.timeout(model.timeoutMs ?? 30_000)])
			: AbortSignal.timeout(model.timeoutMs ?? 30_000);
		let failure = "";
		for (let attempt = 0; attempt < 3; attempt++) {
			signal.throwIfAborted();
			const reply = await postJson(
				model,
				{
					model: model.modelId,
					messages: [
						{
							role: "system",
							content: `${systemPrompt}${failure ? `\nYour prior JSON failed validation: ${failure}. Return one corrected JSON object, no prose.` : ""}`,
						},
						{ role: "user", content: userPrompt },
					],
					response_format: { type: "json_object" },
					temperature: 0,
					max_tokens: maxTokens,
				},
				signal,
			);
			const raw = replySchema.safeParse(reply);
			let value: unknown;
			try {
				value = raw.success ? (JSON.parse(raw.data.choices[0]?.message.content ?? "") as unknown) : undefined;
			} catch {
				value = undefined;
			}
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
