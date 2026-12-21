import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { LlmClient, testModelConnection } from "../src/llm/llm-client.js";
import {
	emptyModelLibrary,
	loadModelLibrary,
	modelLibraryPath,
	modelLibraryView,
	resolveCompletionUrl,
	resolveIncomingModelLibrary,
	resolveModelAuthHeader,
	saveModelLibrary,
} from "../src/llm/model-library.js";

const directories: string[] = [];
afterEach(() => {
	delete process.env.SENTINEL_STRICT_PRIVATE_MODEL;
	for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});
function dataDir(): string {
	const path = mkdtempSync(join(resolve("apps/server/test"), ".llm-test-"));
	directories.push(path);
	return path;
}

describe("custom OpenAI-compatible model router", () => {
	it("persists exact role routes while redacting secret fields and preserving secrets on partial update", () => {
		const dir = dataDir();
		const config = emptyModelLibrary();
		config.models.push({
			id: "internal-vllm",
			name: "Internal vLLM",
			baseUrl: "http://127.0.0.1:17777/v1",
			modelId: "qwen-internal",
			apiKey: "top-secret-model-key",
		});
		config.roles.extractor = "internal-vllm";
		saveModelLibrary(dir, config);
		expect(loadModelLibrary(dir)).toMatchObject({
			roles: { extractor: "internal-vllm" },
			models: [{ id: "internal-vllm", baseUrl: "http://127.0.0.1:17777/v1", apiKey: "top-secret-model-key" }],
		});
		expect(readFileSync(modelLibraryPath(dir), "utf8")).toContain("top-secret-model-key");
		const view = modelLibraryView(loadModelLibrary(dir));
		expect(view.models[0]).toMatchObject({ id: "internal-vllm", hasApiKey: true, hasCustomCa: false });
		expect(JSON.stringify(view)).not.toContain("top-secret-model-key");

		// Preserves existing apiKey when editing metadata with preserveApiKey: true
		const merged = resolveIncomingModelLibrary(
			{
				version: 1,
				models: [
					{
						id: "internal-vllm",
						name: "Renamed Gateway",
						baseUrl: "http://127.0.0.1:17777/api/v3",
						modelId: "qwen-internal",
						preserveApiKey: true,
					},
				],
				roles: { extractor: "internal-vllm", matcher: null, triage: null, reporter: null },
			},
			loadModelLibrary(dir),
		);
		expect(merged.models[0]?.apiKey).toBe("top-secret-model-key");
		expect(merged.models[0]?.baseUrl).toBe("http://127.0.0.1:17777/api/v3");

		expect(() => saveModelLibrary(dir, { ...config, roles: { ...config.roles, matcher: "missing" } })).toThrow();
	});

	it("resolves auto and exact custom URLs plus custom auth headers and key formats", () => {
		expect(resolveCompletionUrl("http://10.0.0.5:8000", "auto").toString()).toBe(
			"http://10.0.0.5:8000/v1/chat/completions",
		);
		expect(resolveCompletionUrl("http://10.0.0.5:8000/v1", "auto").toString()).toBe(
			"http://10.0.0.5:8000/v1/chat/completions",
		);
		expect(resolveCompletionUrl("https://llm.corp.local/api/paas/v4", "auto").toString()).toBe(
			"https://llm.corp.local/api/paas/v4/chat/completions",
		);
		expect(
			resolveCompletionUrl(
				"https://azure.corp.local/openai/deployments/gpt/chat/completions?api-version=2024-06-01",
				"exact",
			).toString(),
		).toBe("https://azure.corp.local/openai/deployments/gpt/chat/completions?api-version=2024-06-01");

		expect(
			resolveModelAuthHeader({
				id: "a",
				name: "A",
				baseUrl: "http://127.0.0.1:8000/v1",
				modelId: "m",
				apiKey: "plain-token-123",
			}),
		).toEqual(["Authorization", "Bearer plain-token-123"]);
		expect(
			resolveModelAuthHeader({
				id: "b",
				name: "B",
				baseUrl: "http://127.0.0.1:8000/v1",
				modelId: "m",
				apiKey: "Bearer already-prefixed",
			}),
		).toEqual(["Authorization", "Bearer already-prefixed"]);
		expect(
			resolveModelAuthHeader({
				id: "c",
				name: "C",
				baseUrl: "http://127.0.0.1:8000/v1",
				modelId: "m",
				authHeader: "api-key",
				authPrefix: "",
				apiKey: "ak:sk-custom/format+99",
			}),
		).toEqual(["api-key", "ak:sk-custom/format+99"]);
	});

	it("sends json_object to custom endpoint, retries invalid Zod JSON twice, and supports custom key header + exact URL", async () => {
		const calls: Array<{ url: string; apiKeyHeader: string; authorization: string; model: string; body: string }> = [];
		const server = createServer(async (request, response) => {
			const parts: Buffer[] = [];
			for await (const chunk of request) parts.push(Buffer.from(chunk));
			const body = Buffer.concat(parts).toString("utf8");
			const parsed = JSON.parse(body) as { model: string; response_format?: { type: string } };
			calls.push({
				url: String(request.url ?? ""),
				apiKeyHeader: String(request.headers["api-key"] ?? ""),
				authorization: String(request.headers.authorization ?? ""),
				model: parsed.model,
				body,
			});
			// Simulate upstream returning 400 on first call when response_format is unsupported on exact route
			if (request.url?.includes("no-json-mode") && parsed.response_format) {
				response.writeHead(400, { "Content-Type": "application/json" });
				response.end(JSON.stringify({ error: { message: "response_format not supported" } }));
				return;
			}
			response.writeHead(200, { "Content-Type": "application/json" });
			if (request.url?.includes("no-json-mode")) {
				response.end(
					JSON.stringify({
						choices: [{ message: { content: '```json\n{"items":["fenced-ok"]}\n```' } }],
					}),
				);
				return;
			}
			response.end(
				JSON.stringify({
					choices: [{ message: { content: calls.length < 3 ? '{"items":[]}' : '{"items":["valid"]}' } }],
				}),
			);
		});
		await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
		try {
			const address = server.address();
			if (!address || typeof address === "string") throw new Error("Expected TCP listener");
			const dir = dataDir();
			const config = emptyModelLibrary();
			config.models.push(
				{
					id: "m1",
					name: "Fixture",
					baseUrl: `http://127.0.0.1:${address.port}/v1`,
					modelId: "private-fixture",
					apiKey: "fixture-key",
				},
				{
					id: "m2",
					name: "Custom Gateway",
					baseUrl: `http://127.0.0.1:${address.port}/custom/no-json-mode?api-version=2025-01`,
					urlMode: "exact",
					authHeader: "api-key",
					authPrefix: "",
					modelId: "gateway-model",
					apiKey: "ak:custom-token#2026",
				},
			);
			config.roles.extractor = "m1";
			config.roles.matcher = "m2";
			saveModelLibrary(dir, config);

			const result = await new LlmClient(dir).complete(
				"extractor",
				z.strictObject({ items: z.array(z.string()).min(1) }),
				"Return a strict object",
				"Harmless sample",
			);
			expect(result).toEqual({ items: ["valid"] });
			expect(calls).toHaveLength(3);
			expect(calls[0]).toMatchObject({
				url: "/v1/chat/completions",
				authorization: "Bearer fixture-key",
				model: "private-fixture",
			});
			expect(calls[1]?.body).toContain("failed validation");

			const customResult = await new LlmClient(dir).complete(
				"matcher",
				z.strictObject({ items: z.array(z.string()).min(1) }),
				"Return a strict object",
				"Gateway sample",
			);
			expect(customResult).toEqual({ items: ["fenced-ok"] });
			const lastCall = calls[calls.length - 1];
			expect(lastCall).toMatchObject({
				url: "/custom/no-json-mode?api-version=2025-01",
				apiKeyHeader: "ak:custom-token#2026",
				authorization: "",
				model: "gateway-model",
			});

			const gatewayModel = config.models[1];
			if (!gatewayModel) throw new Error("Expected gateway model");
			const probe = await testModelConnection(gatewayModel);
			expect(probe.ok).toBe(true);
			expect(probe.status).toBe(200);
			expect(probe.resolvedUrl).toBe(`http://127.0.0.1:${address.port}/custom/no-json-mode?api-version=2025-01`);
		} finally {
			await new Promise<void>((done) => server.close(() => done()));
		}
	});

	it("rejects public model hosts only when SENTINEL_STRICT_PRIVATE_MODEL=1 is enabled", async () => {
		process.env.SENTINEL_STRICT_PRIVATE_MODEL = "1";
		const dir = dataDir();
		const config = emptyModelLibrary();
		config.models.push({
			id: "public",
			name: "Blocked under strict mode",
			baseUrl: "https://example.com/v1",
			modelId: "fixture",
		});
		config.roles.reporter = "public";
		saveModelLibrary(dir, config);
		await expect(
			new LlmClient(dir).complete("reporter", z.object({ ok: z.boolean() }), "System", "User"),
		).rejects.toThrow("internal host");
		const publicModel = config.models[0];
		if (!publicModel) throw new Error("Expected public model");
		const probe = await testModelConnection(publicModel);
		expect(probe.ok).toBe(false);
		expect(probe.error).toContain("internal host");
	});
});
