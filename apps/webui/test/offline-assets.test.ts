import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const webui = fileURLToPath(new URL("../", import.meta.url));
function sourceFiles(path: string): string[] {
	return readdirSync(path, { withFileTypes: true }).flatMap((item) => {
		const child = join(path, item.name);
		return item.isDirectory() ? sourceFiles(child) : item.isFile() && !item.name.includes(".test.") ? [child] : [];
	});
}

describe("offline frontend assets and clean product boundary", () => {
	it("provides local icons for the console and standalone public fill page", () => {
		const consoleHtml = readFileSync(join(webui, "index.html"), "utf8");
		const fillHtml = readFileSync(join(webui, "fill.html"), "utf8");
		const favicon = readFileSync(join(webui, "public", "favicon.svg"), "utf8");
		expect(consoleHtml).toContain('href="/favicon.svg"');
		expect(fillHtml).toContain('href="data:image/svg+xml,');
		expect(favicon).toContain("<svg ");
		expect(favicon).not.toMatch(/<script\b|<image\b|<foreignObject\b/i);
		expect(consoleHtml).not.toMatch(/<link\b[^>]+href="https?:\/\//i);
		expect(fillHtml).not.toMatch(/<link\b[^>]+href="https?:\/\//i);
	});

	it("contains no remote scripts, fonts, images, stylesheets or legacy console modules", () => {
		const files = [join(webui, "index.html"), join(webui, "fill.html"), ...sourceFiles(join(webui, "src"))];
		for (const file of files) {
			const content = readFileSync(file, "utf8");
			expect(content, file).not.toMatch(/<(?:script|link|img)\b[^>]*(?:src|href)=["']https?:\/\//i);
			expect(content, file).not.toMatch(/(?:@import\s+url\(|url\()['"]?https?:\/\//i);
			expect(content, file).not.toMatch(/ProjectSwitcher|ProjectGate|VersionCheck|@earendil-works\/|pi-coding-agent/);
		}
		const fillEntry = readFileSync(join(webui, "src", "fill.tsx"), "utf8");
		expect(fillEntry).not.toMatch(/from\s+["']\.\/App|from\s+["']antd/);
	});
});
