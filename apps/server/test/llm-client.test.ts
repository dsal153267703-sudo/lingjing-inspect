import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { LlmClient } from "../src/llm/llm-client.js";
import {
	emptyModelLibrary,
	loadModelLibrary,
	modelLibraryPath,
	modelLibraryView,
	saveModelLibrary,
} from "../src/llm/model-library.js";

const directories: string[] = [];
afterEach(() => {
	for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});
function dataDir(): string {
	const path = mkdtempSync(join(resolve("apps/server/test"), ".llm-test-"));
	directories.push(path);
	return path;
}

describe("private structured model router", () => {
	it("persists exact role routes while redacting secret fields from the response view", () => {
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
		expect(loadModelLibrary(dir)).toEqual(config);
		expect(readFileSync(modelLibraryPath(dir), "utf8")).toContain("top-secret-model-key");
		const view = modelLibraryView(loadModelLibrary(dir));
		expect(view.models[0]).toMatchObject({ id: "internal-vllm", hasApiKey: true, hasCustomCa: false });
		expect(JSON.stringify(view)).not.toContain("top-secret-model-key");
		expect(() => saveModelLibrary(dir, { ...config, roles: { ...config.roles, matcher: "missing" } })).toThrow();
	});

	it("sends json_object to the selected private endpoint and retries invalid Zod JSON twice", async () => {
		const calls: Array<{ authorization: string; model: string; body: string }> = [];
		const server = createServer(async (request, response) => {
			const parts: Buffer[] = [];
			for await (const chunk of request) parts.push(Buffer.from(chunk));
			const body = Buffer.concat(parts).toString("utf8");
			const parsed = JSON.parse(body) as { model: string; response_format: { type: string } };
			calls.push({ authorization: String(request.headers.authorization ?? ""), model: parsed.model, body });
			expect(request.url).toBe("/v1/chat/completions");
			expect(parsed.response_format.type).toBe("json_object");
			response.writeHead(200, { "Content-Type": "application/json" });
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
			config.models.push({
				id: "m1",
				name: "Fixture",
				baseUrl: `http://127.0.0.1:${address.port}/v1`,
				modelId: "private-fixture",
				apiKey: "fixture-key",
			});
			config.roles.extractor = "m1";
			saveModelLibrary(dir, config);
			const result = await new LlmClient(dir).complete(
				"extractor",
				z.strictObject({ items: z.array(z.string()).min(1) }),
				"Return a strict object",
				"Harmless sample",
			);
			expect(result).toEqual({ items: ["valid"] });
			expect(calls).toHaveLength(3);
			expect(calls[0]).toMatchObject({ authorization: "Bearer fixture-key", model: "private-fixture" });
			expect(calls[1]?.body).toContain("failed validation");
		} finally {
			await new Promise<void>((done) => server.close(() => done()));
		}
	});

	it("rejects public model hosts before any request is sent", async () => {
		const dir = dataDir();
		const config = emptyModelLibrary();
		config.models.push({ id: "public", name: "Not allowed", baseUrl: "https://example.com/v1", modelId: "fixture" });
		config.roles.reporter = "public";
		saveModelLibrary(dir, config);
		await expect(
			new LlmClient(dir).complete("reporter", z.object({ ok: z.boolean() }), "System", "User"),
		).rejects.toThrow("internal host");
	});
});
