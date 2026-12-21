import ExcelJS from "exceljs";
import { expect, it, vi } from "vitest";
import { buildSbomImportTemplate } from "../src/agents/sbom-spreadsheet.js";

it("retries a failed cold build and coalesces concurrent SBOM template requests", async () => {
	const failedBuild = vi.spyOn(ExcelJS.Workbook.prototype, "addWorksheet").mockImplementationOnce(() => {
		throw new Error("simulated workbook build failure");
	});
	try {
		await expect(buildSbomImportTemplate()).rejects.toThrow("simulated workbook build failure");
	} finally {
		failedBuild.mockRestore();
	}

	const addWorksheet = vi.spyOn(ExcelJS.Workbook.prototype, "addWorksheet");
	try {
		const templates = await Promise.all(Array.from({ length: 12 }, () => buildSbomImportTemplate()));
		expect(addWorksheet).toHaveBeenCalledTimes(2);
		expect(templates[0]?.length).toBeGreaterThan(1000);
		for (const template of templates) expect(template).toBe(templates[0]);
		expect(await buildSbomImportTemplate()).toBe(templates[0]);
		expect(addWorksheet).toHaveBeenCalledTimes(2);
	} finally {
		addWorksheet.mockRestore();
	}
});
