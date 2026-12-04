import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
	plugins: [react()],
	build: {
		rolldownOptions: {
			input: {
				console: fileURLToPath(new URL("./index.html", import.meta.url)),
				fill: fileURLToPath(new URL("./fill.html", import.meta.url)),
			},
		},
	},
});
