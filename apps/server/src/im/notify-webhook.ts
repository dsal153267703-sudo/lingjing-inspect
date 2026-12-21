/** Private-enterprise IM configuration and bounded group-robot delivery. */
import { createHmac, X509Certificate } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { existsSync, readFileSync } from "node:fs";
import { type ClientRequest, request as httpRequest, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { join } from "node:path";
import { createSecureContext } from "node:tls";
import { writePrivateJsonAtomic } from "../lib/fs-safe.js";
import { isPlainObject } from "../lib/text-sanitize.js";

export type ImChannel = "dingtalk" | "feishu" | "wecom";
export interface ImRecipient {
	ownerName?: string;
	mobile?: string;
	dingtalkUserId?: string;
	feishuOpenId?: string;
	wecomUserId?: string;
}
export interface ImMessage {
	title: string;
	markdown: string;
	actionUrl?: string;
	urgent?: boolean;
}
export interface WebhookTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	webhook: string;
	secret?: string;
	keyword?: string;
	apiBaseUrl?: string;
	caCertPem?: string;
}
export interface AppTarget {
	id: string;
	channel: ImChannel;
	enabled: boolean;
	apiBaseUrl: string;
	caCertPem?: string;
	appId?: string;
	appSecret?: string;
	corpId?: string;
	corpSecret?: string;
	agentId?: number;
	/** Used for administrative alerts when no owner is supplied. */
	alertRecipientId?: string;
}
export interface ImConfig {
	webhooks: WebhookTarget[];
	apps: AppTarget[];
}
export type WebhookTargetView = Omit<WebhookTarget, "secret" | "caCertPem"> & {
	hasSecret: boolean;
	hasCustomCa: boolean;
};
export type AppTargetView = Omit<AppTarget, "appSecret" | "corpSecret" | "caCertPem"> & {
	hasAppSecret: boolean;
	hasCorpSecret: boolean;
	hasCustomCa: boolean;
};
export interface ImConfigView {
	webhooks: WebhookTargetView[];
	apps: AppTargetView[];
}
export interface ImDelivery {
	id: string;
	channel: ImChannel;
	mode: "webhook" | "app";
	ok: boolean;
	error?: string;
}

const MAX_REPLY_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 3000;
const IDENTIFIER = /^[A-Za-z0-9_-]{1,128}$/;

function object(value: unknown): Record<string, unknown> {
	return isPlainObject(value) ? value : {};
}

function text(value: unknown): string {
	return typeof value === "string" ? value.trim() : "";
}

function optionalText(value: unknown): string | undefined {
	const valueText = text(value);
	return valueText || undefined;
}

function channel(value: unknown): ImChannel {
	if (value === "feishu" || value === "dingtalk" || value === "wecom") return value;
	throw new Error("IM 渠道无效");
}

function normalizeConfig(value: unknown): ImConfig {
	const source = object(value);
	if (!Array.isArray(source.webhooks) || !Array.isArray(source.apps)) throw new Error("IM 配置格式无效");
	const ids = new Set<string>();
	const webhooks = source.webhooks.map((item): WebhookTarget => {
		const input = object(item);
		const id = text(input.id);
		if (!IDENTIFIER.test(id) || ids.has(id)) throw new Error("IM 配置标识无效或重复");
		ids.add(id);
		const target: WebhookTarget = {
			id,
			channel: channel(input.channel),
			enabled: input.enabled === true,
			webhook: text(input.webhook),
			...(optionalText(input.secret) ? { secret: text(input.secret) } : {}),
			...(optionalText(input.keyword) ? { keyword: text(input.keyword) } : {}),
			...(optionalText(input.apiBaseUrl) ? { apiBaseUrl: text(input.apiBaseUrl) } : {}),
			...(optionalText(input.caCertPem) ? { caCertPem: text(input.caCertPem) } : {}),
		};
		if (target.enabled) {
			if (!target.webhook) throw new Error("已启用的群机器人缺少 webhook");
			routedWebhook(target.webhook, target.apiBaseUrl);
			validateCa(target.caCertPem);
		}
		return target;
	});
	const apps = source.apps.map((item): AppTarget => {
		const input = object(item);
		const id = text(input.id);
		if (!IDENTIFIER.test(id) || ids.has(id)) throw new Error("IM 配置标识无效或重复");
		ids.add(id);
		const target: AppTarget = {
			id,
			channel: channel(input.channel),
			enabled: input.enabled === true,
			apiBaseUrl: text(input.apiBaseUrl),
			...(optionalText(input.caCertPem) ? { caCertPem: text(input.caCertPem) } : {}),
			...(optionalText(input.appId) ? { appId: text(input.appId) } : {}),
			...(optionalText(input.appSecret) ? { appSecret: text(input.appSecret) } : {}),
			...(optionalText(input.corpId) ? { corpId: text(input.corpId) } : {}),
			...(optionalText(input.corpSecret) ? { corpSecret: text(input.corpSecret) } : {}),
			...(Number.isSafeInteger(input.agentId) && Number(input.agentId) > 0 ? { agentId: Number(input.agentId) } : {}),
			...(optionalText(input.alertRecipientId) ? { alertRecipientId: text(input.alertRecipientId) } : {}),
		};
		if (target.enabled) {
			privateEndpointUrl(target.apiBaseUrl);
			validateCa(target.caCertPem);
			if (
				(target.channel === "wecom" && (!target.corpId || !target.corpSecret || !target.agentId)) ||
				(target.channel !== "wecom" &&
					(!target.appId || !target.appSecret || (target.channel === "dingtalk" && !target.agentId)))
			)
				throw new Error("企业应用凭证不完整");
			if (target.alertRecipientId && !IDENTIFIER.test(target.alertRecipientId))
				throw new Error("管理员 IM 接收人 ID 无效");
		}
		return target;
	});
	return { webhooks, apps };
}

function sameImOrigin(left: string | undefined, right: string | undefined): boolean {
	if (!left?.trim() || !right?.trim()) return !left?.trim() && !right?.trim();
	try {
		return new URL(left.trim()).origin === new URL(right.trim()).origin;
	} catch {
		return false;
	}
}

export function imConfigView(config: ImConfig): ImConfigView {
	return {
		webhooks: config.webhooks.map(({ secret, caCertPem, ...rest }) => ({
			...rest,
			hasSecret: Boolean(secret),
			hasCustomCa: Boolean(caCertPem),
		})),
		apps: config.apps.map(({ appSecret, corpSecret, caCertPem, ...rest }) => ({
			...rest,
			hasAppSecret: Boolean(appSecret),
			hasCorpSecret: Boolean(corpSecret),
			hasCustomCa: Boolean(caCertPem),
		})),
	};
}

/** Merge incoming IM config with optional secret preservation flags (same-origin protected). */
export function resolveIncomingImConfig(value: unknown, existing: ImConfig): ImConfig {
	const source = object(value);
	if (!Array.isArray(source.webhooks) || !Array.isArray(source.apps)) throw new Error("IM 配置格式无效");
	if (source.webhooks.length > 50 || source.apps.length > 50) throw new Error("IM 配置项数量超限");
	const priorWebhooks = new Map(existing.webhooks.map((w) => [w.id, w]));
	const priorApps = new Map(existing.apps.map((a) => [a.id, a]));
	const mergedWebhooks = source.webhooks.map((item) => {
		const input = object(item);
		const id = text(input.id);
		const prior = priorWebhooks.get(id);
		const webhook = text(input.webhook);
		const apiBaseUrl = optionalText(input.apiBaseUrl);
		const incomingSecret = optionalText(input.secret);
		const preserveSecret = input.preserveSecret === true;
		if (!incomingSecret && preserveSecret && prior?.secret) {
			if (!sameImOrigin(webhook, prior.webhook) || !sameImOrigin(apiBaseUrl, prior.apiBaseUrl)) {
				throw new Error("修改机器人推送地址或私有化网关源站后不可沿用原加签密钥，请重新填写");
			}
		}
		const secret = incomingSecret ?? (preserveSecret ? prior?.secret : undefined);
		const caCertPem = optionalText(input.caCertPem) ?? (input.preserveCaCert === true ? prior?.caCertPem : undefined);
		return {
			...input,
			webhook,
			...(apiBaseUrl ? { apiBaseUrl } : { apiBaseUrl: undefined }),
			...(secret ? { secret } : { secret: undefined }),
			...(caCertPem ? { caCertPem } : { caCertPem: undefined }),
		};
	});
	const mergedApps = source.apps.map((item) => {
		const input = object(item);
		const id = text(input.id);
		const prior = priorApps.get(id);
		const apiBaseUrl = text(input.apiBaseUrl);
		const incomingAppSecret = optionalText(input.appSecret);
		const incomingCorpSecret = optionalText(input.corpSecret);
		const preserveAppSecret = input.preserveAppSecret === true;
		const preserveCorpSecret = input.preserveCorpSecret === true;
		if (
			((!incomingAppSecret && preserveAppSecret && prior?.appSecret) ||
				(!incomingCorpSecret && preserveCorpSecret && prior?.corpSecret)) &&
			!sameImOrigin(apiBaseUrl, prior?.apiBaseUrl)
		) {
			throw new Error("修改企业应用服务源站地址后不可沿用原密钥，请重新填写");
		}
		const appSecret = incomingAppSecret ?? (preserveAppSecret ? prior?.appSecret : undefined);
		const corpSecret = incomingCorpSecret ?? (preserveCorpSecret ? prior?.corpSecret : undefined);
		const caCertPem = optionalText(input.caCertPem) ?? (input.preserveCaCert === true ? prior?.caCertPem : undefined);
		return {
			...input,
			apiBaseUrl,
			...(appSecret ? { appSecret } : { appSecret: undefined }),
			...(corpSecret ? { corpSecret } : { corpSecret: undefined }),
			...(caCertPem ? { caCertPem } : { caCertPem: undefined }),
		};
	});
	return normalizeConfig({ webhooks: mergedWebhooks, apps: mergedApps });
}

export function imConfigPath(dataDir: string): string {
	return join(dataDir, "im-config.json");
}

export function loadImConfig(dataDir: string): ImConfig {
	const path = imConfigPath(dataDir);
	if (!existsSync(path)) return { webhooks: [], apps: [] };
	return normalizeConfig(JSON.parse(readFileSync(path, "utf8") as string) as unknown);
}

/** Credentials are stored only in a private file and replaced atomically. */
export function saveImConfig(dataDir: string, config: ImConfig): void {
	writePrivateJsonAtomic(imConfigPath(dataDir), normalizeConfig(config));
}

function normalizedHost(value: string): string {
	return value
		.toLowerCase()
		.replace(/^\[|\]$/g, "")
		.replace(/\.$/, "");
}

function unwrapMappedIpv4(value: string): string {
	const host = normalizedHost(value);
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

function isPrivateIp(value: string): boolean {
	const host = unwrapMappedIpv4(value);
	if (isIP(host) === 4) {
		if (host === "100.100.100.200") return false;
		const [first, second] = host.split(".").map(Number);
		return (
			first === 10 ||
			first === 127 ||
			(first === 172 && (second ?? 0) >= 16 && (second ?? 0) <= 31) ||
			(first === 192 && second === 168) ||
			(first === 100 && (second ?? 0) >= 64 && (second ?? 0) <= 127)
		);
	}
	if (isIP(host) === 6) {
		if (host === "fd00:ec2::254") return false;
		return host === "::1" || /^(?:fc|fd)[0-9a-f:]*/.test(host);
	}
	return false;
}

function isControlledHost(value: string): boolean {
	const host = normalizedHost(value);
	if (isIP(host)) return isPrivateIp(host);
	if (host === "localhost" || /\.(?:internal|intranet|local|lan|corp|localhost)$/.test(host)) return true;
	return (process.env.SENTINEL_PRIVATE_GATEWAY_HOSTS ?? "")
		.split(",")
		.some((entry) => entry.trim().length > 0 && normalizedHost(entry.trim()) === host);
}

function gatewayUrl(value: string): URL {
	const url = new URL(value);
	const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
	if (
		url.username ||
		url.password ||
		url.hash ||
		(url.protocol !== "https:" && !(loopback && url.protocol === "http:"))
	)
		throw new Error("IM 网关须为 HTTPS 地址（回环测试可用 HTTP）");
	return url;
}

export function privateEndpointUrl(value: string): URL {
	const url = gatewayUrl(value);
	if (!isControlledHost(url.hostname)) throw new Error("IM 网关必须指向内网或显式受控主机");
	return url;
}

/** Preserve the provider path and query when routing through a private API root. */
export function routedWebhook(webhook: string, apiBaseUrl?: string): string {
	const source = gatewayUrl(webhook);
	if (!apiBaseUrl?.trim()) return source.toString();
	const base = privateEndpointUrl(apiBaseUrl);
	if (base.search) throw new Error("IM 网关根地址不可携带查询参数");
	const prefix = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
	return new URL(`${prefix}${source.pathname.replace(/^\/+/, "")}${source.search}`, base.origin).toString();
}

function validateCa(caCertPem?: string): void {
	if (!caCertPem) return;
	const blocks = caCertPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
	if (
		!blocks?.length ||
		caCertPem.replaceAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, "").trim()
	)
		throw new Error("内网 CA 须为有效 PEM 证书");
	for (const block of blocks) new X509Certificate(block);
	createSecureContext({ ca: caCertPem });
}

function isMetadataOrLinkLocalIp(value: string): boolean {
	const host = unwrapMappedIpv4(value);
	if (isIP(host) === 4) {
		if (host === "100.100.100.200") return true;
		const [first, second] = host.split(".").map(Number);
		return (first === 169 && second === 254) || first === 0;
	}
	if (isIP(host) === 6) {
		return host === "fd00:ec2::254" || host === "::" || /^fe[89ab][0-9a-f]:/i.test(host);
	}
	return false;
}

async function resolveSafePublicOrPrivateAddress(
	url: URL,
	requirePrivate: boolean,
): Promise<{ address: string; family: 4 | 6 }> {
	const host = normalizedHost(url.hostname);
	if (isIP(host)) {
		if (isMetadataOrLinkLocalIp(host)) throw new Error("IM 网关禁止指向元数据或链路本地地址");
		if (requirePrivate && !isPrivateIp(host)) throw new Error("IM 网关解析到公网地址");
		return { address: host, family: isIP(host) as 4 | 6 };
	}
	const addresses = await dnsLookup(host, { all: true, verbatim: true });
	if (!addresses.length) throw new Error("IM 网关域名解析失败");
	if (addresses.some((entry) => isMetadataOrLinkLocalIp(entry.address)))
		throw new Error("IM 网关禁止解析到元数据或链路本地地址");
	if (requirePrivate && addresses.some((entry) => !isPrivateIp(entry.address)))
		throw new Error("IM 网关解析到公网地址");
	const first = addresses[0];
	if (!first || (first.family !== 4 && first.family !== 6)) throw new Error("IM 网关地址族无效");
	return { address: first.address, family: first.family };
}

/** No redirects or proxies; controlled DNS is pinned to a verified private address. */
export function requestImJson(
	urlText: string,
	options: {
		method?: "GET" | "POST";
		body?: unknown;
		headers?: Record<string, string>;
		caCertPem?: string | undefined;
		timeoutMs?: number;
		assertCanContinue?: (() => void) | undefined;
	} = {},
): Promise<{ status: number; ok: boolean; data: unknown }> {
	const url = gatewayUrl(urlText);
	const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
	if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000)
		return Promise.reject(new Error("IM 请求时限无效"));
	validateCa(options.caCertPem);
	const body = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body));
	return new Promise((resolve, reject) => {
		let request: ClientRequest | undefined;
		let done = false;
		const finish = (error?: Error, reply?: { status: number; ok: boolean; data: unknown }): void => {
			if (done) return;
			done = true;
			clearTimeout(timer);
			if (error) reject(error);
			else if (reply) resolve(reply);
		};
		const timer = setTimeout(() => {
			const error = new Error("IM 网关请求超过总时限");
			request?.destroy(error);
			finish(error);
		}, timeoutMs);
		void (async () => {
			const enforcePrivate = process.env.SENTINEL_OFFLINE !== "0" || isControlledHost(url.hostname);
			const pinned = await resolveSafePublicOrPrivateAddress(
				enforcePrivate ? privateEndpointUrl(urlText) : url,
				enforcePrivate,
			);
			if (done) return;
			// DNS and provider-token calls can yield while an operator loses access.
			// Recheck immediately before opening each outbound request.
			options.assertCanContinue?.();
			const requestOptions: RequestOptions = {
				method: options.method ?? (body ? "POST" : "GET"),
				agent: false,
				headers: {
					...(body ? { "content-type": "application/json", "content-length": String(body.length) } : {}),
					...options.headers,
				},
				timeout: timeoutMs,
				...(url.protocol === "https:" && options.caCertPem ? { ca: options.caCertPem } : {}),
				...(pinned ? { lookup: (_host, _opts, callback) => callback(null, pinned.address, pinned.family) } : {}),
			};
			request = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, requestOptions, (response) => {
				const chunks: Buffer[] = [];
				let size = 0;
				response.on("data", (chunk: Buffer) => {
					size += chunk.length;
					if (size > MAX_REPLY_BYTES) {
						const error = new Error("IM 网关响应超过 1 MiB");
						response.destroy(error);
						finish(error);
						return;
					}
					chunks.push(chunk);
				});
				response.on("error", (error: Error) => finish(error));
				response.on("end", () => {
					try {
						const raw = Buffer.concat(chunks).toString("utf8");
						const status = response.statusCode ?? 0;
						finish(undefined, {
							status,
							ok: status >= 200 && status < 300,
							data: raw ? (JSON.parse(raw) as unknown) : null,
						});
					} catch {
						finish(new Error("IM 网关响应不是合法 JSON"));
					}
				});
			});
			request.on("error", (error: Error) => finish(error));
			request.on("timeout", () => request?.destroy(new Error("IM 网关请求超时")));
			request.end(body);
		})().catch((error: unknown) => finish(error instanceof Error ? error : new Error(String(error))));
	});
}

export function dingtalkSignedUrl(webhook: string, secret: string, at: number): string {
	if (!secret) return webhook;
	const url = new URL(webhook);
	url.searchParams.set("timestamp", String(at));
	url.searchParams.set("sign", createHmac("sha256", secret).update(`${at}\n${secret}`).digest("base64"));
	return url.toString();
}

export function feishuSignature(seconds: number, secret: string): string {
	return createHmac("sha256", `${seconds}\n${secret}`).update("").digest("base64");
}

export function buildWebhookPayload(target: WebhookTarget, message: ImMessage, recipient?: ImRecipient): unknown {
	const title = message.title.slice(0, 200);
	const markdown = `${target.keyword ? `${target.keyword}\n` : ""}${message.markdown.slice(0, 8000)}`;
	const mobile = recipient?.mobile && /^\+?[0-9]{6,20}$/.test(recipient.mobile) ? recipient.mobile : undefined;
	if (target.channel === "dingtalk") {
		const userId =
			recipient?.dingtalkUserId && IDENTIFIER.test(recipient.dingtalkUserId) ? recipient.dingtalkUserId : undefined;
		return {
			msgtype: "markdown",
			markdown: { title, text: markdown },
			at: { isAtAll: false, ...(mobile ? { atMobiles: [mobile] } : {}), ...(userId ? { atUserIds: [userId] } : {}) },
		};
	}
	if (target.channel === "feishu") {
		const openId =
			recipient?.feishuOpenId && IDENTIFIER.test(recipient.feishuOpenId) ? recipient.feishuOpenId : undefined;
		const seconds = Math.floor(Date.now() / 1000);
		return {
			timestamp: String(seconds),
			...(target.secret ? { sign: feishuSignature(seconds, target.secret) } : {}),
			msg_type: "interactive",
			card: {
				config: { wide_screen_mode: true },
				header: { template: message.urgent ? "red" : "blue", title: { tag: "plain_text", content: title } },
				elements: [{ tag: "markdown", content: `${openId ? `<at id=${openId}></at>\n` : ""}${markdown}` }],
			},
		};
	}
	return {
		msgtype: "markdown",
		markdown: { content: markdown.replace(/^#{1,6}\s+(.*)$/gm, "**$1**").slice(0, 4000) },
		...(mobile ? { mentioned_mobile_list: [mobile] } : {}),
	};
}

export async function sendWebhookNotifications(
	config: ImConfig,
	message: ImMessage,
	recipient?: ImRecipient,
	assertCanContinue?: () => void,
): Promise<ImDelivery[]> {
	return Promise.all(
		config.webhooks
			.filter((target) => target.enabled)
			.map(async (target): Promise<ImDelivery> => {
				try {
					const endpoint = routedWebhook(target.webhook, target.apiBaseUrl);
					const url =
						target.channel === "dingtalk" ? dingtalkSignedUrl(endpoint, target.secret ?? "", Date.now()) : endpoint;
					const reply = await requestImJson(url, {
						method: "POST",
						body: buildWebhookPayload(target, message, recipient),
						caCertPem: target.caCertPem,
						assertCanContinue,
					});
					const data = object(reply.data);
					const success = reply.ok && (target.channel === "feishu" ? data.code === 0 : data.errcode === 0);
					if (!success) throw new Error(`IM 群机器人响应失败 HTTP ${reply.status}`);
					return { id: target.id, channel: target.channel, mode: "webhook", ok: true };
				} catch (error) {
					return {
						id: target.id,
						channel: target.channel,
						mode: "webhook",
						ok: false,
						error: error instanceof Error ? error.message : "IM 发送失败",
					};
				}
			}),
	);
}
