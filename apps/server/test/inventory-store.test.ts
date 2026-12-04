import { describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";
import { createInventoryStore } from "../src/inventory-store.js";

describe("inventory store", () => {
	it("performs typed CRUD and indexed component/page queries", () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			const first = inventory.createSystem({
				id: "sys-1",
				code: "S1",
				name: "Core",
				criticality: "core",
				techStack: ["nginx", "postgres"],
			});
			expect(first.techStack).toEqual(["nginx", "postgres"]);
			inventory.createSystem({ id: "sys-2", code: "S2", name: "Backup" });
			expect(inventory.listSystems({ limit: 1, offset: 1 })).toHaveLength(1);
			expect(inventory.updateSystem("sys-1", { department: "Finance", env: "staging" })).toMatchObject({
				department: "Finance",
				env: "staging",
			});
			expect(inventory.updateSystem("missing", { name: "x" })).toBeNull();

			const owner = inventory.createOwner({
				id: "owner-1",
				systemId: "sys-1",
				name: "Alice",
				imChannel: "feishu",
				imUserId: "ou-1",
			});
			expect(owner.role).toBe("owner");
			expect(inventory.updateOwner(owner.id, { role: "primary", email: "a@example.test" })?.role).toBe("primary");
			expect(inventory.listOwners("sys-1")).toHaveLength(1);

			const asset = inventory.createAsset({
				id: "asset-1",
				systemId: "sys-1",
				hostname: "host-1",
				osType: "linux",
				osArch: "amd64",
			});
			expect(inventory.updateAsset(asset.id, { hostIp: "10.0.0.7" })?.hostIp).toBe("10.0.0.7");
			expect(inventory.listAssets("sys-1")).toHaveLength(1);

			const component = inventory.createComponent({
				id: "component-1",
				systemId: "sys-1",
				source: "manual",
				ecosystem: "npm",
				name: "react",
				version: "19.3.0",
				purl: "pkg:npm/react@19.3.0",
			});
			inventory.createComponent({
				id: "component-2",
				systemId: "sys-1",
				source: "manual",
				ecosystem: "npm",
				name: "react",
				version: "18.0.0",
				purl: "pkg:npm/react@18.0.0",
			});
			expect(inventory.findComponentsByName("sys-1", "react", { limit: 1 })).toHaveLength(1);
			expect(inventory.findComponentsByPurl("pkg:npm/react@19.3.0")).toMatchObject([{ id: component.id }]);
			expect(inventory.listComponents("sys-1", { limit: 1, offset: 1 })).toHaveLength(1);
			expect(inventory.updateComponent(component.id, { version: "19.3.1" })?.version).toBe("19.3.1");
			expect(inventory.deleteComponent("component-2")).toBe(true);
			expect(inventory.deleteComponent("component-2")).toBe(false);
			expect(() => inventory.listSystems({ limit: 0 })).toThrow(/page/);
		} finally {
			db.close();
		}
	});

	it("enforces cross-table cascade and does not silently create orphan owners", () => {
		const db = openDatabase(":memory:");
		try {
			const inventory = createInventoryStore(db);
			expect(() =>
				inventory.createOwner({ systemId: "missing", name: "n", imChannel: "email", imUserId: "u" }),
			).toThrow(/FOREIGN KEY/);
			inventory.createSystem({ id: "system", code: "SYS", name: "System" });
			inventory.createOwner({ id: "owner", systemId: "system", name: "n", imChannel: "email", imUserId: "u" });
			inventory.createAsset({ id: "asset", systemId: "system" });
			inventory.createComponent({
				id: "component",
				systemId: "system",
				source: "manual",
				ecosystem: "other",
				name: "component",
				version: "1",
			});
			expect(inventory.deleteSystem("system")).toBe(true);
			expect(inventory.getOwner("owner")).toBeNull();
			expect(inventory.getAsset("asset")).toBeNull();
			expect(inventory.getComponent("component")).toBeNull();
			expect(inventory.getSystem("system")).toBeNull();
		} finally {
			db.close();
		}
	});
});
