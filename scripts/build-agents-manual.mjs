import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildAgentsManualDocx } from "../apps/server/dist/agents/agents-manual.js";

const repoRoot = resolve(import.meta.dirname, "..");
const shotDir = resolve(repoRoot, "docs", "manual-screenshots");
const outPath = resolve(repoRoot, "docs", "检查终端使用说明.docx");

const specs = [
	{
		id: "overview",
		file: "01-agents-overview.png",
		caption: "「灵镜探针」主页面全景：终端清单、异常离线溯源标识与「下载使用说明 (.docx)」入口",
	},
	{
		id: "enroll",
		file: "02-agents-enroll-modal.png",
		caption: "「预登记灵镜探针」弹窗：填写终端编号、操作系统、芯片架构并生成一次性安装参数",
	},
	{
		id: "downloads",
		file: "03-agents-downloads-tokens.png",
		caption: "三平台内网离线安装包下载区（Windows / Linux x86_64 / 国产 ARM64）与终端接入密钥管理表",
	},
	{
		id: "tray",
		file: "04-windows-tray-gui.png",
		caption: "Windows 灵镜探针桌面托盘 GUI 实拍：展示在线受控状态、心跳与合规退出入口",
	},
	{
		id: "signature",
		file: "05-windows-pe-signature.png",
		caption: "Windows 灵镜探针 Authenticode SHA-256 数字签名属性实拍（消除系统误报）",
	},
	{
		id: "detail",
		file: "06-agents-detail-modal.png",
		caption: "「终端详情」弹窗：8 类全维度实时采集（含 Fat JAR 深度解析）与 7 类通用免升级只读核查",
	},
];

const screenshots = [];
for (const spec of specs) {
	const full = resolve(shotDir, spec.file);
	if (!existsSync(full)) {
		throw new Error(`Missing manual screenshot: ${full}`);
	}
	screenshots.push({
		id: spec.id,
		caption: spec.caption,
		png: readFileSync(full),
	});
}

mkdirSync(resolve(repoRoot, "docs"), { recursive: true });
const docx = buildAgentsManualDocx(screenshots);
writeFileSync(outPath, docx);
console.log(`Generated ${outPath} (${docx.length} bytes, ${screenshots.length} embedded PNG screenshots)`);
