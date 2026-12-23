/**
 * Plain-Chinese, screenshot-illustrated Word (.docx) user manual builder and reader
 * for the "检查终端" (Inspection Agents) module. Zero external dependencies.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildZipArchive, xmlEscape } from "./zip-utils.js";

export interface ManualScreenshot {
	id: string;
	caption: string;
	png: Buffer;
}

export interface ManualSection {
	heading: string;
	paragraphs?: string[];
	bullets?: string[];
	steps?: string[];
	callout?: { title: string; body: string; tone?: "info" | "warn" | "tip" };
	table?: { headers: string[]; rows: string[][] };
	screenshotId?: string;
}

function readPngDimensions(png: Buffer): { width: number; height: number } {
	// Standard PNG signature (8 bytes) + IHDR length (4) + "IHDR" (4) + width (4 BE) + height (4 BE)
	if (
		png.length >= 24 &&
		png[0] === 0x89 &&
		png[1] === 0x50 &&
		png[2] === 0x4e &&
		png[3] === 0x47 &&
		png.subarray(12, 16).toString("ascii") === "IHDR"
	) {
		const width = png.readUInt32BE(16);
		const height = png.readUInt32BE(20);
		if (width > 0 && height > 0 && width <= 16384 && height <= 16384) {
			return { width, height };
		}
	}
	return { width: 1280, height: 720 };
}

function para(
	text: string,
	opts: {
		style?: string;
		bold?: boolean;
		color?: string;
		sizeHalfPt?: number;
		spaceBefore?: number;
		spaceAfter?: number;
		indentLeft?: number;
		align?: "left" | "center" | "right";
		shading?: string;
		leftBorder?: string;
		bottomBorder?: string;
	} = {},
): string {
	const pPr: string[] = [];
	if (opts.style) pPr.push(`<w:pStyle w:val="${opts.style}"/>`);
	if (opts.align) pPr.push(`<w:jc w:val="${opts.align}"/>`);
	if (opts.spaceBefore !== undefined || opts.spaceAfter !== undefined) {
		pPr.push(
			`<w:spacing w:before="${opts.spaceBefore ?? 0}" w:after="${opts.spaceAfter ?? 80}" w:line="320" w:lineRule="auto"/>`,
		);
	}
	if (opts.indentLeft) pPr.push(`<w:ind w:left="${opts.indentLeft}"/>`);
	if (opts.shading) pPr.push(`<w:shd w:val="clear" w:color="auto" w:fill="${opts.shading}"/>`);
	if (opts.leftBorder || opts.bottomBorder) {
		const parts: string[] = [];
		if (opts.leftBorder) parts.push(`<w:left w:val="single" w:sz="24" w:space="8" w:color="${opts.leftBorder}"/>`);
		if (opts.bottomBorder)
			parts.push(`<w:bottom w:val="single" w:sz="12" w:space="6" w:color="${opts.bottomBorder}"/>`);
		pPr.push(`<w:pBdr>${parts.join("")}</w:pBdr>`);
	}
	const rPr: string[] = [
		'<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/>',
		...(opts.bold ? ["<w:b/>"] : []),
		`<w:color w:val="${opts.color ?? "1E293B"}"/>`,
		`<w:sz w:val="${opts.sizeHalfPt ?? 21}"/>`,
		`<w:szCs w:val="${opts.sizeHalfPt ?? 21}"/>`,
	];
	const lines = text.split("\n");
	const runs = lines
		.map((line, idx) => `${idx > 0 ? "<w:br/>" : ""}<w:t xml:space="preserve">${xmlEscape(line)}</w:t>`)
		.join("");
	return `<w:p>${pPr.length ? `<w:pPr>${pPr.join("")}</w:pPr>` : ""}<w:r><w:rPr>${rPr.join("")}</w:rPr>${runs}</w:r></w:p>`;
}

function tableXml(headers: string[], rows: string[][]): string {
	const colCount = Math.max(headers.length, 1);
	const totalWidth = 9360; // Portrait A4 printable width (~6.5 inches in twips)
	const colW = Math.floor(totalWidth / colCount);
	const grid = Array.from({ length: colCount }, () => `<w:gridCol w:w="${colW}"/>`).join("");
	const borders =
		'<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>' +
		'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>' +
		'<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>' +
		'<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>' +
		'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>' +
		'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/></w:tblBorders>';
	const renderRow = (cells: string[], header: boolean, rowIdx: number): string => {
		const fill = header ? "1E3A5F" : rowIdx % 2 === 1 ? "F8FAFC" : "FFFFFF";
		const color = header ? "FFFFFF" : "1E293B";
		const tds = Array.from({ length: colCount }, (_, i) => {
			const cellText = cells[i] ?? "";
			return (
				`<w:tc><w:tcPr><w:tcW w:w="${colW}" w:type="dxa"/>` +
				`<w:shd w:val="clear" w:color="auto" w:fill="${fill}"/>` +
				'<w:tcMar><w:top w:w="90" w:type="dxa"/><w:bottom w:w="90" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar></w:tcPr>' +
				`${para(cellText, { bold: header, color, sizeHalfPt: header ? 19 : 18, spaceBefore: 0, spaceAfter: 0 })}</w:tc>`
			);
		}).join("");
		return `<w:tr>${header ? "<w:trPr><w:tblHeader/></w:trPr>" : ""}${tds}</w:tr>`;
	};
	return (
		`<w:tbl><w:tblPr><w:tblW w:w="${totalWidth}" w:type="dxa"/>${borders}</w:tblPr>` +
		`<w:tblGrid>${grid}</w:tblGrid>` +
		`${renderRow(headers, true, 0)}` +
		`${rows.map((r, i) => renderRow(r, false, i + 1)).join("")}</w:tbl>`
	);
}

function imageParagraphXml(rId: string, docPrId: number, name: string, widthPx: number, heightPx: number): string {
	// Fit comfortably inside A4 portrait printable width (6.3 inches = 5,760,720 EMU) and max height 4.4 inches (4,023,360 EMU)
	const maxWidthEmu = 5_760_720;
	const maxHeightEmu = 4_023_360;
	const pxToEmu = 9525; // 96 DPI
	let cx = widthPx * pxToEmu;
	let cy = heightPx * pxToEmu;
	if (cx > maxWidthEmu) {
		const ratio = maxWidthEmu / cx;
		cx = Math.round(cx * ratio);
		cy = Math.round(cy * ratio);
	}
	if (cy > maxHeightEmu) {
		const ratio = maxHeightEmu / cy;
		cx = Math.round(cx * ratio);
		cy = Math.round(cy * ratio);
	}
	const safeName = xmlEscape(name);
	return (
		'<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="120" w:after="60"/></w:pPr>' +
		"<w:r><w:drawing>" +
		'<wp:inline distT="0" distB="0" distL="0" distR="0">' +
		`<wp:extent cx="${cx}" cy="${cy}"/>` +
		'<wp:effectExtent l="0" t="0" r="0" b="0"/>' +
		`<wp:docPr id="${docPrId}" name="${safeName}" descr="${safeName}"/>` +
		'<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>' +
		'<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">' +
		'<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">' +
		'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">' +
		`<pic:nvPicPr><pic:cNvPr id="${docPrId}" name="${safeName}"/><pic:cNvPicPr/></pic:nvPicPr>` +
		`<pic:blipFill><a:blip r:embed="${rId}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
		`<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${cx}" cy="${cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>` +
		"</pic:pic></a:graphicData></a:graphic>" +
		"</wp:inline></w:drawing></w:r></w:p>"
	);
}

/** Canonical plain-Chinese content sections for the "检查终端" module manual. */
export function buildAgentsManualSections(): ManualSection[] {
	return [
		{
			heading: "1. 模块简介：什么是「灵镜探针」？",
			paragraphs: [
				"「灵镜探针」（LingJing Agent）是灵镜智查平台安装在业务服务器（支持 Windows、Linux 和国产银河麒麟）上的轻量级只读安全检查客户端。您不需要每次收到上级漏洞通报后逐台登录服务器敲命令，也不需要因为新漏洞而频繁升级客户端。",
				"只要在服务器上装好「灵镜探针」，灵镜智查管理平台就能根据您上传的 Word / PDF 排查通知，自动识别要查什么（包括中间件、开发框架、Spring Boot Fat JAR 整包应用、数据库、系统补丁、配置文件和暴露端口），自动向对应服务器发起只读核查并给出是否合规的结论。",
			],
			callout: {
				title: "核心安全边界（只读、待复核）",
				body: "灵镜探针仅执行受约束的只读核查原语及管理员批准的只读命令模板，不接受模型直接下发任意 Shell。扫描证据可能不完整，版本和合规结论须按证据等级复核；Windows 数字签名也不能保证所有安全软件均不拦截。",
				tone: "tip",
			},
			screenshotId: "overview",
		},
		{
			heading: "2. 快速上手四步法（新手 5 分钟完成接入）",
			paragraphs: ["把一台新服务器接入「灵镜探针」，只需要按下面 4 步操作即可："],
			steps: [
				"第一步【预登记并下载 enroll.json】：在「灵镜探针」页面右上角点击蓝色按钮「预登记终端」，填写终端编号、主机名、操作系统、架构与管理端地址（wss://管理端IP:端口/ws/agent），保存后会弹出「一次性安装参数（enroll.json）」——直接点击「一键下载 enroll-xxx.json」即可（注意：离线安装包中故意不含明文 config.json，接入文件必须由预登记单独生成）。",
				"第二步【下载离线安装包】：在本页下方「客户端安装包下载」区域，根据服务器类型点击下载对应的 .zip 离线安装包（包内已完整附带 install.ps1 / install.sh 安装脚本、bin/ 可执行程序、enroll.example.json 模板与 README-安装说明.txt）。",
				"第三步【目标服务器加密导入并启动】：将离线包、下载的 enroll.json 和管理端 TLS 证书 server.crt 拷入服务器，按第 4 节执行 install.ps1（Windows）或 install.sh（Linux/银河麒麟）。脚本会自动将 enroll.json 加密写入 agent.enc.json 与 config.key，安装完成后删除临时明文 enroll.json 即可。",
				"第四步【确认上线与资产绑定】：回到「灵镜探针」列表点击「刷新」，看到该服务器状态变为绿色「在线受控」、离线原因为「运行正常」即表示接入成功。随后可在「资产与组件」页面把该终端绑定到对应业务系统。",
			],
			screenshotId: "enroll",
		},
		{
			heading: "3. 离线安装包下载与终端接入密钥说明",
			paragraphs: [
				"页面中部提供三类平台的离线压缩包下载，全部为纯内网免联网安装；页面下方「终端接入密钥」用于统一管理各批服务器使用的注册令牌。",
			],
			table: {
				headers: ["安装包类型", "适用服务器环境", "内置主要文件"],
				rows: [
					[
						"Windows 客户端 (64 位)",
						"Windows Server 2016/2019/2022、Windows 10/11",
						"install.ps1、bin\\（4 个已签名可执行程序与 SHA256SUMS）、sentinel-codesign.cer、enroll.example.json 与 README-安装说明.txt",
					],
					[
						"Linux / 银河麒麟 (x86_64)",
						"CentOS / Rocky / Ubuntu / Debian / 银河麒麟 V10 (x86_64)",
						"install.sh、bin/（4 个静态二进制程序与 SHA256SUMS）、enroll.example.json 与 README-安装说明.txt",
					],
					[
						"国产信创 / 银河麒麟 (ARM64)",
						"飞腾、鲲鹏处理器 + 银河麒麟 V10 / 统信 UOS (ARM64)",
						"install.sh、bin/（ARM64 原生二进制程序与 SHA256SUMS）、enroll.example.json 与 README-安装说明.txt",
					],
				],
			},
			callout: {
				title: "密钥安全管理提示",
				body: "每个「终端接入密钥」仅在创建成功瞬间展示一次明文，后台数据库只保存不可逆的 SHA-256 摘要。如某台服务器下线或怀疑密钥泄露，请在「终端接入密钥」表格中直接点击红色「停用」按钮立即作废。",
				tone: "warn",
			},
			screenshotId: "downloads",
		},
		{
			heading: "4. 各平台安装部署步骤（无明文 config.json 加密导入流程）",
			paragraphs: [
				"重要说明：本平台客户端绝不在安装包或服务器上明文保存 config.json！每台服务器都使用在「预登记终端」下载的一次性 enroll.json，由包内安装脚本（install.ps1 / install.sh）通过安全 stdin 加密写入 agent.enc.json 与 config.key，安装完毕立即删除临时 enroll.json。安装包内另附 enroll.example.json 供查阅字段格式。",
			],
			steps: [
				'Windows 服务器部署（以“管理员身份”运行 PowerShell，无需手动建安装目录）：\n① 自动创建临时解压目录并解压 windows-amd64.zip（包内已包含 install.ps1、bin\\、sentinel-codesign.cer、enroll.example.json）：\n   Expand-Archive -Path .\\windows-amd64.zip -DestinationPath C:\\Temp\\sentinel-win -Force; Set-Location C:\\Temp\\sentinel-win\n② 将从平台「预登记终端」下载的 enroll.json 和管理端证书 server.crt 放到 C:\\Temp\\sentinel-win 目录；\n③ 收紧 enroll.json 权限（install.ps1 会强制校验仅 SYSTEM 与 Administrators 可读）：\n   icacls .\\enroll.json /inheritance:r /grant:r "SYSTEM:F" "Administrators:F"\n④ 执行安装脚本（脚本会自动创建 C:\\Program Files\\SentinelAgent 与 C:\\ProgramData\\SentinelAgent 目录并设置私有 ACL、加密写入 agent.enc.json 与 config.key、导入代码签名证书并启动 SentinelGuard 服务与托盘）：\n   .\\install.ps1 -EnrollmentFile .\\enroll.json -CaCertificateFile .\\server.crt -CodeSigningCertFile .\\sentinel-codesign.cer -RequireValidSignature\n   （如管理端证书已由企业内部 CA 信任，可将 -CaCertificateFile .\\server.crt 替换为 -UseSystemCa）\n⑤ 删除临时明文文件：Remove-Item .\\enroll.json -Force',
				"Linux / 银河麒麟服务器部署（使用 root 用户，无需手动建 /opt/sentinel-agent 目录）：\n① 自动创建临时解压目录并解压安装包（ARM64 机用 linux-arm64.zip，包内已包含 install.sh、bin/、enroll.example.json）：\n   mkdir -p /tmp/sentinel-pkg && unzip -o linux-amd64.zip -d /tmp/sentinel-pkg && cd /tmp/sentinel-pkg\n② 将从平台「预登记终端」下载的 enroll.json 与管理端证书 server.crt 放到 /tmp/sentinel-pkg，并收紧权限为仅 root 可读：\n   chown root:root ./enroll.json && chmod 600 ./enroll.json\n③ 执行安装脚本（脚本会自动创建 /opt/sentinel-agent、/var/lib/sentinel-agent 与 /run/sentinel-agent 目录及权限、安装二进制、加密写入 agent.enc.json 与 config.key，并注册唯一主服务 sentinel-guard.service，其中 sentinel-agent.service 为其别名，由 Guard 进程统一监护子进程 sentinel-agent）：\n   bash ./install.sh --enroll-file ./enroll.json --ca-file ./server.crt\n   （若管理端证书已受系统 CA 信任，可将 --ca-file ./server.crt 替换为 --use-system-ca）\n④ 安装成功后立即删除临时明文文件：rm -f ./enroll.json，并执行 systemctl status sentinel-guard.service 确认 active (running)。",
			],
			bullets: [
				"Windows 桌面托盘 GUI：安装完成后，右下角系统托盘会出现「灵镜探针」蓝色盾牌图标。右键或双击打开界面即可一目了然地查看「在线受控状态」、管理端连接状态、心跳时间，以及在获得管理员 8 位动态授权码后安全退出。",
			],
			callout: {
				title: "加密配置存放位置（无需手动新建 config.json）",
				body: "Windows 实际生效的加密配置位于 C:\\ProgramData\\SentinelAgent\\agent.enc.json（密钥 config.key）；Linux / 银河麒麟位于 /var/lib/sentinel-agent/agent.enc.json（密钥 config.key，权限 0600）。如需查看所需 JSON 字段格式，可查阅安装包内的 enroll.example.json。",
				tone: "tip",
			},
			screenshotId: "tray",
		},
		{
			heading: "5. Windows 数字签名与防误报说明",
			paragraphs: [
				"针对部分 Windows Defender 或终端安全软件可能误报自研客户端的问题，本平台发布的 Windows 客户端已内置完整的 PE 版本资源信息、标准清单并经过 Authenticode SHA-256 代码签名；同时所有采集与核查动作均通过 Windows 原生只读 Win32 接口实现，不调用 PowerShell / CMD / WMIC，也不读取其他进程内存。",
				"在 Windows 资源管理器中右键查看客户端程序「属性 → 数字签名」，可核验其完整签名信息（见下图）。",
			],
			screenshotId: "signature",
		},
		{
			heading: "6. 终端详情、8 类全维度采集与 Fat JAR 深度排查",
			paragraphs: [
				"点击终端列表中的终端名称或「详情与核查」按钮，即可打开「终端详情」弹窗。平台提供资产采集与安全只读核查；除固定探针外，管理员可审核模型提出的受约束只读命令模板。采集范围受权限、文件系统、超时和排除规则约束；覆盖不完整时应显示原因，不得自动判定符合。",
			],
			table: {
				headers: ["采集维度", "自动发现的内容范围", "典型排查场景"],
				rows: [
					["系统软件包", "RPM / DPKG / Windows 已安装软件与注册表清单", "操作系统软件升级、基础包 CVE 核查"],
					[
						"中间件与运行时",
						"Nginx / OpenResty / Apache / Tomcat / IIS / Redis / MySQL / PostgreSQL / MongoDB / Kafka / Nacos / Docker / Kubelet / JDK / Go / PHP / Python / Node",
						"各类中间件版本漏洞排查（含绿色免安装自定义目录部署）",
					],
					[
						"Java 组件包（深度 Fat JAR）",
						"运行中 java -jar 进程、Spring Boot Fat JAR（BOOT-INF/lib 全量零拷贝解析）、WAR/EAR、Shaded/Uber JAR 多 pom.properties 与剥离类指纹（如 Log4j2 JndiLookup、Fastjson、Struts2、Shiro）",
						"整包打成单个 JAR 运行的微服务 / OA 内部组件精准定位",
					],
					[
						"Python / Node 组件",
						"虚拟环境 site-packages、requirements.txt、package-lock.json、node_modules",
						"Django / Flask / FastAPI / Next.js / Express 等框架排查",
					],
					[
						"多语言 Web 框架",
						"PHP Composer（Laravel/ThinkPHP/WordPress）、Go 二进制编译信息、.NET deps.json、Ruby Gemfile.lock",
						"跨语言多栈业务应用排查",
					],
					["系统内核与基线", "Linux / 银河麒麟发行版与内核版本、Windows 系统版本", "内核漏洞与操作系统合规排查"],
					[
						"端口与进程",
						"全机监听端口与运行进程镜像/启动参数（自动脱敏密码与令牌）",
						"高危端口对外暴露与危险启动参数排查",
					],
				],
			},
			callout: {
				title: "关于整包打成 JAR 运行的 Java 应用",
				body: "很多业务系统将整个应用及几百个依赖包打成单个可执行的 Fat JAR（如 erp-app.jar）。本平台已对 Fat JAR 做专门深度优化：客户端不仅通过只读系统接口自动定位运行中的 java -jar 路径，还能零拷贝扫描 BOOT-INF/lib 内全部嵌套 JAR（不再受 8 MB 截断限制）、识别内嵌 Tomcat 版本、解析 BOOT-INF/classpath.idx，并在配置审计时深入检查 Fat JAR 内部的 BOOT-INF/classes/application.yml（自动对数据库密码、密钥做脱敏隐藏）。",
				tone: "info",
			},
			screenshotId: "detail",
		},
		{
			heading: "7. 只读核查原语与排查发起自动联动",
			paragraphs: [
				"上级 Word / PDF 通知仅上传至管理端供模型解析，不传给检查终端。服务端生成结构化核查建议；固定只读探针可按授权下发，模型提出的只读命令模板须经管理员明确审核后才能发送。检查终端只收到核查类型、受限参数和任务编号；证据不足时返回待复核，不伪造合规结论。",
			],
			table: {
				headers: ["只读核查类型", "通俗用途", "典型参数示例"],
				rows: [
					[
						"通用软件/框架/补丁检索",
						"输入任意软件名、框架名、国产 OA 名或 Windows KB 号，横跨 8 层实时检索（含 Fat JAR 内部组件）",
						"关键词：log4j,fastjson,geoserver,KB5034441",
					],
					[
						"服务与框架版本核查（零停服）",
						"零停服收集进程 PID、身份及关联构件的版本线索；进程关联的磁盘版本只是候选，不能直接证明内存中实际加载版本。无可信进程内证据时标记待复核，不自动判符合。",
						"选择服务：Nginx / Tomcat / Spring Boot / Struts2 / Log4j2 / Django / ThinkPHP / ASP.NET Core / Windows 补丁",
					],
					[
						"配置文件合规基线审计",
						"按正则核查配置文件（含 Fat JAR 内嵌 application.yml），支持「必须包含 / 禁止出现 / 仅摘录」；敏感凭据文件天然禁止访问",
						"目标：sshd，模式：必须包含，正则：^\\s*PermitRootLogin\\s+no\\b",
					],
					[
						"漏洞特征文件排查（EDR 全盘静默）",
						"在 Windows（A:\\–Z:\\ 及无盘符 NTFS 挂载卷）、Linux 与银河麒麟（/proc/mounts 全本地物理盘）后台静默全盘全路径排查可疑 JSP / WAR / JAR / 配置文件及可选内容特征，支持最高 32 层深度，自动跳过伪文件系统与网络共享盘，硬性屏蔽私钥与口令文件",
						"扫描范围：全盘全路径 (full_disk)，通配符：*ecology*.jsp，最大深度：24",
					],
					[
						"监听端口暴露核查",
						"检查指定端口是否开放，可勾选「仅检查对外暴露（0.0.0.0）」排除仅本机 127.0.0.1 监听",
						"端口：6379，仅对外暴露：是",
					],
					[
						"运行进程与启动参数核查",
						"按正则筛选运行中进程与 JVM 启动参数（如 -jar 路径），含敏感词自动脱敏",
						"过滤正则：log4j|spring|app\\.jar",
					],
					[
						"经典系统配置只读匹配",
						"快速查阅系统发行版、内核或 sshd/nginx 只读配置摘要",
						"配置项：os-release，匹配词：VERSION",
					],
					[
						"经批准的只读命令模板",
						"模型提出检查意图，管理员审核后按操作系统固定白名单执行版本查询或指定文件内容匹配；不接收任意 Shell、管道或写操作",
						"只读文件匹配：受限路径 + 关键字 + 输出上限",
					],
				],
			},
		},
		{
			heading: "8. 异常离线溯源与合法退出授权",
			paragraphs: ["为防止有人私自关闭或暴力结束服务器上的灵镜探针，客户端内置双进程防篡改守护机制（Guard）："],
			bullets: [
				"异常离线自动溯源：一旦灵镜探针被任务管理器（Taskmgr.exe）、kill -9 或第三方清理软件强行终止，守护进程会立即记录「终止应用名称与进程号（PID）」，并在「灵镜探针」列表的「离线原因」列以红色高亮标签展示，同时推送告警。",
				"合法退出流程：如确实因服务器维护需要临时停止客户端，请联系管理员进入「退出审计」页面点击「批准退出」，生成 8 位动态授权码（离线断网主机可使用 6 位挑战码离线签发），在客户端托盘 GUI 或 sentinel-ctl 中输入授权码即可合规退出，状态会正常显示为「已授权退出」而非异常告警。",
			],
		},
		{
			heading: "9. 常见问题解答（FAQ）",
			table: {
				headers: ["常见问题", "排查与解决方法"],
				rows: [
					[
						"主机里原本没有 /opt/sentinel-agent 或 SentinelAgent 目录怎么办？",
						"完全正常，不需要提前手动创建！执行安装包自带的 install.sh（Linux/银河麒麟）或 install.ps1（Windows）时，脚本会自动创建 /opt/sentinel-agent、/var/lib/sentinel-agent、/run/sentinel-agent（或 Windows 下的 C:\\Program Files\\SentinelAgent、C:\\ProgramData\\SentinelAgent）并配置最小访问权限。只需将压缩包解压到任意临时目录（如 /tmp/sentinel-pkg 或 C:\\Temp\\sentinel-win）后运行安装脚本即可。",
					],
					[
						"解压客户端安装包后为什么找不到 config.json？",
						"这是安全设计而非缺文件！客户端不在安装包或磁盘上保存明文 config.json。请先在管理平台「灵镜探针 → 预登记终端」中登记目标主机并点击「一键下载 enroll-xxx.json」，再通过包内自带的 install.ps1（-EnrollmentFile）或 install.sh（--enroll-file）加密写入 agent.enc.json 与 config.key；包内也附带了 enroll.example.json 模板与 README-安装说明.txt。",
					],
					[
						"点击「下载安装包 (.zip)」提示找不到文件？",
						"请确认服务端 dist/agents 目录下存在 windows-amd64.zip、linux-amd64.zip、linux-arm64.zip 离线包（或已配置环境变量 SENTINEL_AGENT_DOWNLOADS）。默认内置版本已随安装包就绪。",
					],
					[
						"普通用户看不到某些服务器或无法点「预登记终端」？",
						"平台严格执行最小权限与资产隔离。只有拥有「检查终端管理（agents:manage）」权限且被管理员完整分配了对应业务系统的账号，才能对该系统的终端执行采集与核查；仅分配单个组件的账号不可越权操作整台主机。",
					],
					[
						"服务器只跑了一个几十 MB 的 Spring Boot Fat JAR，或正在运行 Django/ThinkPHP/ASP.NET Core 等框架，不停止业务能查到精确版本吗？",
						"不停止业务也能收集有价值的版本线索，但不能保证所有框架都能得到进程内精确版本。客户端只读关联 PID、启动时间和部署构件；JAR、deps.json、虚拟环境或锁文件中的版本默认是候选。若文件已替换、动态装载或缺少可信运行时声明，必须标记待复核，不得将磁盘安全版本自动判为运行中安全。",
					],
					[
						"排查中途网络断开、客户端掉线或管理端重启，正在跑的任务会不会丢失或出错？",
						"已提交的任务和结果由持久队列、校验摘要与幂等入库保护；网络恢复后可能重发，只有管理端确认业务结果已持久化才回发确认。存储写入失败或队列已满会显式报错并保留待处理状态，不能承诺断电、磁盘故障或恶意终端下绝对零误差；遇到未完成任务请查看重试和审计状态。",
					],
					[
						"终端执行「配置审计」时会不会把数据库密码或私钥回传给平台？",
						"不会。客户端内置强硬的敏感文件黑名单（自动拒绝 shadow、id_rsa、*.key、*.pem、*.jks、*.env、SAM 等），且回传前自动对含 password/token/secret/access_key 的配置行替换为 <redacted>。",
					],
				],
			},
		},
	];
}

/** Build a styled OOXML Word (.docx) document embedding any supplied PNG screenshots. */
export function buildAgentsManualDocx(screenshots: ManualScreenshot[] = []): Buffer {
	const sections = buildAgentsManualSections();
	const screenshotById = new Map(screenshots.map((s) => [s.id, s]));

	const mediaFiles: Array<{ rId: string; target: string; png: Buffer }> = [];
	const bodyParts: string[] = [];

	// Cover / Title header
	bodyParts.push(
		para("灵镜智查（LingJing Inspect）", {
			bold: true,
			color: "1E3A5F",
			sizeHalfPt: 22,
			spaceBefore: 0,
			spaceAfter: 40,
		}),
	);
	bodyParts.push(
		para("「灵镜探针」客户端使用说明手册", {
			style: "Heading1",
			bold: true,
			color: "0F172A",
			sizeHalfPt: 38,
			spaceBefore: 0,
			spaceAfter: 100,
			bottomBorder: "1E3A5F",
		}),
	);
	bodyParts.push(
		para(
			"适用对象：安全运维人员、系统负责人、平台管理员  |  版本：v1.2 开发候选（断点恢复、客户端持久重放与运行框架版本线索均须按实机验收记录核对）",
			{
				color: "64748B",
				sizeHalfPt: 18,
				spaceBefore: 40,
				spaceAfter: 200,
			},
		),
	);

	let figIndex = 0;
	let relIndex = 2; // rId1 is styles.xml

	for (const sec of sections) {
		bodyParts.push(
			para(sec.heading, {
				style: "Heading2",
				bold: true,
				color: "1E3A5F",
				sizeHalfPt: 26,
				spaceBefore: 240,
				spaceAfter: 100,
				bottomBorder: "DBEAFE",
			}),
		);
		for (const p of sec.paragraphs ?? []) {
			bodyParts.push(para(p, { color: "1E293B", sizeHalfPt: 20, spaceBefore: 40, spaceAfter: 90 }));
		}
		for (const step of sec.steps ?? []) {
			bodyParts.push(
				para(step, {
					color: "0F172A",
					sizeHalfPt: 20,
					spaceBefore: 50,
					spaceAfter: 80,
					indentLeft: 260,
					shading: "F8FAFC",
					leftBorder: "2563EB",
				}),
			);
		}
		for (const bullet of sec.bullets ?? []) {
			bodyParts.push(
				para(`•  ${bullet}`, {
					color: "1E293B",
					sizeHalfPt: 20,
					spaceBefore: 40,
					spaceAfter: 80,
					indentLeft: 260,
				}),
			);
		}
		if (sec.table) {
			bodyParts.push(tableXml(sec.table.headers, sec.table.rows));
			bodyParts.push(para("", { spaceBefore: 0, spaceAfter: 100 }));
		}
		if (sec.callout) {
			const border = sec.callout.tone === "warn" ? "D97706" : sec.callout.tone === "tip" ? "059669" : "2563EB";
			const bg = sec.callout.tone === "warn" ? "FFFBEB" : sec.callout.tone === "tip" ? "ECFDF5" : "EFF6FF";
			bodyParts.push(
				para(`【${sec.callout.title}】\n${sec.callout.body}`, {
					color: "1E293B",
					sizeHalfPt: 19,
					spaceBefore: 80,
					spaceAfter: 120,
					indentLeft: 180,
					shading: bg,
					leftBorder: border,
				}),
			);
		}
		if (sec.screenshotId) {
			const shot = screenshotById.get(sec.screenshotId);
			if (shot && shot.png.length > 24) {
				figIndex += 1;
				const rId = `rId${relIndex++}`;
				const target = `media/image${figIndex}.png`;
				mediaFiles.push({ rId, target, png: shot.png });
				const { width, height } = readPngDimensions(shot.png);
				bodyParts.push(imageParagraphXml(rId, figIndex, `figure-${figIndex}.png`, width, height));
				bodyParts.push(
					para(`图 ${figIndex}：${shot.caption}`, {
						color: "475569",
						sizeHalfPt: 18,
						align: "center",
						spaceBefore: 20,
						spaceAfter: 140,
					}),
				);
			}
		}
	}

	const documentXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ' +
		'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" ' +
		'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">' +
		`<w:body>${bodyParts.join("")}` +
		'<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>' +
		"</w:body></w:document>";

	const stylesXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
		'<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="微软雅黑"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:rPrDefault></w:docDefaults>' +
		'<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>' +
		'<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="38"/></w:rPr></w:style>' +
		'<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>' +
		"</w:styles>";

	const contentTypesXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
		'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
		'<Default Extension="xml" ContentType="application/xml"/>' +
		'<Default Extension="png" ContentType="image/png"/>' +
		'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
		'<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>' +
		"</Types>";

	const rootRelsXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
		'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
		"</Relationships>";

	const imageRels = mediaFiles
		.map(
			(m) =>
				`<Relationship Id="${m.rId}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="${m.target}"/>`,
		)
		.join("");
	const docRelsXml =
		'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
		'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
		'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
		`${imageRels}</Relationships>`;

	const entries: Array<{ name: string; data: Buffer; store?: boolean }> = [
		{ name: "[Content_Types].xml", data: Buffer.from(contentTypesXml, "utf8") },
		{ name: "_rels/.rels", data: Buffer.from(rootRelsXml, "utf8") },
		{ name: "word/_rels/document.xml.rels", data: Buffer.from(docRelsXml, "utf8") },
		{ name: "word/styles.xml", data: Buffer.from(stylesXml, "utf8") },
		{ name: "word/document.xml", data: Buffer.from(documentXml, "utf8") },
		...mediaFiles.map((m) => ({ name: `word/${m.target}`, data: m.png, store: true })),
	];
	return buildZipArchive(entries);
}

const DEFAULT_MANUAL_CANDIDATES = [
	resolve(fileURLToPath(new URL("../../../../docs/检查终端使用说明.docx", import.meta.url))),
	resolve("docs/检查终端使用说明.docx"),
];

/**
 * Serve the pre-generated screenshot-illustrated Word manual from docs/检查终端使用说明.docx,
 * falling back safely to an on-the-fly build if the static file has not been generated yet.
 */
export function readAgentsManualDocx(overridePath?: string): Buffer {
	const candidates = overridePath ? [overridePath] : DEFAULT_MANUAL_CANDIDATES;
	for (const candidate of candidates) {
		try {
			if (existsSync(candidate)) {
				const st = statSync(candidate);
				if (st.isFile() && st.size > 100 && st.size <= 32 * 1024 * 1024) {
					return readFileSync(candidate);
				}
			}
		} catch {
			// Try next candidate or fallback
		}
	}
	return buildAgentsManualDocx();
}
