import { afterEach, describe, expect, it, vi } from "vitest";
import { apiPages } from "../src/lib/api.js";
import { createInventoryChildrenLoader } from "../src/pages/inventory-children.js";

interface Row {
	id: string;
}

afterEach(() => vi.unstubAllGlobals());

describe("Inventory child pagination and selection isolation", () => {
	it("loads all 2,053 SBOM components using server-compliant 200-row pages", async () => {
		const components = Array.from({ length: 2053 }, (_, index) => ({ id: `component-${index}` }));
		const requests: string[] = [];
		vi.stubGlobal("fetch", async (input: unknown) => {
			const path = String(input);
			requests.push(path);
			const offset = Number(new URL(path, "http://local.test").searchParams.get("offset") ?? "0");
			const body = path.includes("/sbom?")
				? { components: components.slice(offset, offset + 200) }
				: path.includes("/owners?")
					? { owners: [{ id: "owner-1" }] }
					: { assets: [{ id: "asset-1" }] };
			return new Response(JSON.stringify(body), { status: 200 });
		});
		const states: Array<{ owners: Row[]; assets: Row[]; components: Row[] }> = [];
		const errors: unknown[] = [];
		const loader = createInventoryChildrenLoader<Row, Row, Row>(
			apiPages,
			(state) => states.push(state),
			(error) => errors.push(error),
		);
		await loader.load("qa-system", false);
		expect(errors).toEqual([]);
		expect(states.at(-1)?.owners).toEqual([{ id: "owner-1" }]);
		expect(states.at(-1)?.assets).toEqual([{ id: "asset-1" }]);
		expect(states.at(-1)?.components).toHaveLength(2053);
		const sbomRequests = requests.filter((path) => path.includes("/sbom?"));
		expect(sbomRequests).toHaveLength(11);
		expect(sbomRequests[0]).toContain("limit=200&offset=0");
		expect(sbomRequests.at(-1)).toContain("limit=200&offset=2000");
		expect(requests.find((path) => path.includes("/owners?"))).toContain("limit=200&offset=0");
		expect(requests.find((path) => path.includes("/assets?"))).toContain("limit=200&offset=0");
	});

	it("discards an older system response when a second system is selected", async () => {
		let releaseOld: (rows: Row[]) => void = () => {
			throw new Error("Delayed page was never requested");
		};
		const oldComponents = new Promise<Row[]>((resolve) => {
			releaseOld = resolve;
		});
		const fetchPage = async <T>(path: string, key: string): Promise<T[]> => {
			if (path.includes("/sys-a/sbom")) return (await oldComponents) as T[];
			if (key === "components") return [{ id: "component-b" }] as T[];
			if (key === "owners") return [{ id: "owner-b" }] as T[];
			return [{ id: "asset-b" }] as T[];
		};
		const states: Array<{ owners: Row[]; assets: Row[]; components: Row[] }> = [];
		const errors: unknown[] = [];
		const loader = createInventoryChildrenLoader<Row, Row, Row>(
			fetchPage,
			(state) => states.push(state),
			(error) => errors.push(error),
		);
		const old = loader.load("sys-a", false);
		await loader.load("sys-b", false);
		releaseOld([{ id: "component-a" }]);
		await old;
		expect(errors).toEqual([]);
		expect(states.at(-1)).toEqual({
			owners: [{ id: "owner-b" }],
			assets: [{ id: "asset-b" }],
			components: [{ id: "component-b" }],
		});
		expect(states.some((state) => state.components.some((row) => row.id === "component-a"))).toBe(false);
	});

	it("never requests owner or host data for a component-restricted system", async () => {
		const paths: string[] = [];
		const fetchPage = async <T>(path: string): Promise<T[]> => {
			paths.push(path);
			return [{ id: "assigned-component" }] as T[];
		};
		const states: Array<{ owners: Row[]; assets: Row[]; components: Row[] }> = [];
		const loader = createInventoryChildrenLoader<Row, Row, Row>(
			fetchPage,
			(state) => states.push(state),
			() => {
				throw new Error("Unexpected inventory fetch failure");
			},
		);
		await loader.load("scoped-system", true);
		expect(paths).toEqual(["/api/inventory/systems/scoped-system/sbom"]);
		expect(states.at(-1)).toEqual({
			owners: [],
			assets: [],
			components: [{ id: "assigned-component" }],
		});
	});
});
