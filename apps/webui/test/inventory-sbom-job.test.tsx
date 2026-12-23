import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { InventoryPage, inventorySbomJobOutcome } from "../src/pages/InventoryPage.js";

describe("inventory SBOM asynchronous job UI", () => {
	it("does not label queued or unproven work as a successful collection", () => {
		expect(
			inventorySbomJobOutcome({ job: { id: "a", status: "queued", errorMessage: null }, businessCommitted: false }),
		).toBe("pending");
		expect(
			inventorySbomJobOutcome({
				job: { id: "a", status: "completed", errorMessage: null },
				businessCommitted: false,
			}),
		).toBe("unproven");
		expect(
			inventorySbomJobOutcome({
				job: { id: "a", status: "completed", errorMessage: null },
				businessCommitted: true,
			}),
		).toBe("completed");
		expect(
			inventorySbomJobOutcome({
				job: { id: "a", status: "failed", errorMessage: "collector failed" },
				businessCommitted: true,
			}),
		).toBe("failed");
		const markup = renderToStaticMarkup(<InventoryPage />);
		expect(markup).toContain("业务系统与组件资产台账");
		expect(markup).not.toContain("已从检查端采集");
	});
});
