import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App.js";
import { ApiError, apiBinary, apiJson, apiPages } from "../src/lib/api.js";
import { Navigation, navigationGroups, pageFromPath } from "../src/shell/navigation.js";

afterEach(() => vi.unstubAllGlobals());

describe("four-domain console and public fill routing", () => {
	it("exposes only the required page ids and never routes a fill token through admin navigation", () => {
		expect(navigationGroups.map((group) => group.title)).toEqual([
			"排查工作台",
			"规则与报告",
			"灵镜探针与退出审计",
			"系统设置",
		]);
		expect(navigationGroups.flatMap((group) => group.items.map((item) => item.id))).toEqual([
			"dashboard",
			"campaigns",
			"inventory",
			"triage",
			"remediation",
			"rules",
			"reports",
			"agents",
			"exit-audit",
			"settings",
		]);
		expect(pageFromPath("/")).toBe("dashboard");
		expect(pageFromPath("/exit-audit")).toBe("exit-audit");
		expect(pageFromPath("/fill/abc")).toBeNull();
		expect(pageFromPath("/chat")).toBeNull();
		expect(pageFromPath("/engine")).toBeNull();
		const markup = renderToStaticMarkup(<Navigation active="agents" onNavigate={() => undefined} />);
		expect(markup).toContain('aria-current="page"');
		expect(markup).not.toMatch(/ProjectSwitcher|ProjectGate|VersionCheck|渗透/);
	});

	it("renders the public owner form without administrator sidebar or authentication", () => {
		const token = "A".repeat(43);
		const markup = renderToStaticMarkup(<App initialPath={`/fill/${token}`} />);
		expect(markup).toContain("责任人排查填报");
		expect(markup).not.toContain("sentinel-navigation");
		expect(markup).not.toContain("管理员登录");
		expect(markup).not.toContain("全链排查工作台");
		expect(renderToStaticMarkup(<App initialPath="/fill/invalid" />)).toContain("填报链接格式无效");
	});

	it("gates the administrator shell and renders only the designated business page when authenticated", () => {
		const login = renderToStaticMarkup(
			<App initialPath="/agents" initialSession={{ authenticated: false, setupRequired: false }} />,
		);
		expect(login).toContain("管理员登录");
		expect(login).not.toContain("sentinel-navigation");
		const ready = renderToStaticMarkup(
			<App initialPath="/agents" initialSession={{ authenticated: true, setupRequired: false }} />,
		);
		expect(ready).toContain("主导航");
		expect(ready).toContain("灵镜探针");
		expect(ready).not.toContain("ProjectSwitcher");
		const limitedNav = renderToStaticMarkup(
			<Navigation active="inventory" allowedPages={new Set(["dashboard", "inventory"])} onNavigate={() => undefined} />,
		);
		expect(limitedNav).toContain("资产与组件");
		expect(limitedNav).not.toContain("系统设置");
	});
});

describe("same-origin API client", () => {
	it("rejects cross-origin and protocol-relative paths before fetch", async () => {
		const fetchMock = vi.fn();
		vi.stubGlobal("fetch", fetchMock);
		await expect(apiJson("https://public.example/api")).rejects.toThrow("Only same-origin");
		await expect(apiJson("//public.example/api")).rejects.toThrow("Only same-origin");
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("uses same-origin cookies by default, allows public omit, and surfaces HTTP errors", async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }),
			)
			.mockResolvedValueOnce(new Response("ZIP", { status: 200 }))
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ error: "denied" }), {
					status: 403,
					headers: { "content-type": "application/json" },
				}),
			);
		vi.stubGlobal("fetch", fetchMock);
		expect(await apiJson<{ ok: boolean }>("/api/models")).toEqual({ ok: true });
		expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ credentials: "same-origin", referrerPolicy: "no-referrer" });
		expect(await (await apiBinary("/api/agents/v1/downloads/linux-amd64", { credentials: "omit" })).text()).toBe("ZIP");
		expect(fetchMock.mock.calls[1]?.[1]).toMatchObject({ credentials: "omit" });
		const rejected = apiJson("/api/private");
		await expect(rejected).rejects.toBeInstanceOf(ApiError);
		await expect(rejected).rejects.toMatchObject({ status: 403, message: "denied" });
	});

	it("loads paginated endpoint lists without exceeding the server's 200-row maximum", async () => {
		const first = Array.from({ length: 200 }, (_, index) => ({ id: `agent-${index}` }));
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(JSON.stringify({ agents: first }), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify({ agents: [{ id: "agent-200" }] }), { status: 200 }));
		vi.stubGlobal("fetch", fetchMock);
		const agents = await apiPages<{ id: string }>("/api/agents", "agents");
		expect(agents).toHaveLength(201);
		expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
			"/api/agents?limit=200&offset=0",
			"/api/agents?limit=200&offset=200",
		]);
	});
});
