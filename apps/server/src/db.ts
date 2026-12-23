/** The single SentinelInspect database. Schema is kept in sync with docs/SPEC.md §3. */
import { chmodSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

export const DEFAULT_DATABASE_PATH = resolve("data/sentinel.db");

export const SCHEMA_SQL = `PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

-- ==================== 一、内部资产与 SBOM 领域 ====================
CREATE TABLE IF NOT EXISTS business_systems (
  id TEXT PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,                  -- 唯一系统编码，如 SYS-CORE-01
  name TEXT NOT NULL,
  department TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT 'normal', -- core | important | normal
  env TEXT NOT NULL DEFAULT 'prod',           -- prod | staging | test
  tech_stack TEXT NOT NULL DEFAULT '[]',      -- JSON 字符串数组
  remark TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_owners (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',         -- primary | backup | sec_liaison
  im_channel TEXT NOT NULL,                   -- feishu | dingtalk | wecom | email
  im_user_id TEXT NOT NULL,                   -- open_id / userId / 手机号
  email TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_owners_sys ON system_owners(system_id);

-- ==================== 二、跨平台检查端与受控退出审计领域 ====================
CREATE TABLE IF NOT EXISTS agent_tokens (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,            -- 仅存 SHA-256，不存明文
  default_system_id TEXT REFERENCES business_systems(id) ON DELETE SET NULL,
  bound_agent_id TEXT,                         -- 非空时仅允许该终端使用；NULL 为已预登记历史终端的共享鉴权令牌，不自动建终端
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS check_agents (
  id TEXT PRIMARY KEY,                        -- 客户端持久化 UUID
  hostname TEXT NOT NULL,
  display_name TEXT NOT NULL,
  os_type TEXT NOT NULL,                      -- windows | linux | kylinos
  os_distro TEXT NOT NULL,
  os_arch TEXT NOT NULL,                      -- amd64 | arm64
  ip_addrs TEXT NOT NULL DEFAULT '[]',
  agent_version TEXT NOT NULL,
  guard_enabled INTEGER NOT NULL DEFAULT 1,
  protection_state TEXT NOT NULL DEFAULT 'protected', -- protected | exit_authorized | abnormal_offline | maintenance
  online INTEGER NOT NULL DEFAULT 0,
  stale INTEGER NOT NULL DEFAULT 0,
  token_id TEXT NOT NULL REFERENCES agent_tokens(id),
  device_secret_enc TEXT NOT NULL,            -- AES-256-GCM 加密存储的单端对称密钥（用于离线挑战验签与 audit.wal）
  guard_secret_enc TEXT,                       -- 独立 Guard 密钥；未配置时绝不能授予关机宽限
  last_heartbeat_at INTEGER NOT NULL,
  last_hello_at INTEGER NOT NULL DEFAULT 0,
  last_boot_id TEXT NOT NULL DEFAULT '',
  abnormal_acked_at INTEGER NOT NULL DEFAULT 0,
  wal_ack_sequence INTEGER NOT NULL DEFAULT 0,
  wal_ack_signature TEXT NOT NULL DEFAULT '',
  wal_ack_bytes INTEGER NOT NULL DEFAULT 0,
  guard_wal_bytes INTEGER NOT NULL DEFAULT 0,
  legacy_guard_wal_bytes INTEGER NOT NULL DEFAULT 0,
  guard_quota_v2_migrated INTEGER NOT NULL DEFAULT 0,
  legacy_guard_wal_ack_sequence INTEGER NOT NULL DEFAULT 0,
  legacy_guard_wal_ack_signature TEXT NOT NULL DEFAULT '',
  guard_wal_ack_sequence INTEGER NOT NULL DEFAULT 0,
  guard_wal_ack_signature TEXT NOT NULL DEFAULT '',
  guard_provisioned_at INTEGER NOT NULL DEFAULT 0,
  guard_last_heartbeat_at INTEGER NOT NULL DEFAULT 0,
  guard_last_heartbeat_occurred_at INTEGER NOT NULL DEFAULT 0,
  guard_last_heartbeat_nonce TEXT NOT NULL DEFAULT '',
  guard_last_heartbeat_boot_id TEXT NOT NULL DEFAULT '',
  guard_session_nonce TEXT NOT NULL DEFAULT '', -- manager-issued only through independent Guard heartbeat response
  guard_stale_alerted_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agents_token ON check_agents(token_id);

CREATE TABLE IF NOT EXISTS system_assets (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  host_ip TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os_type TEXT NOT NULL DEFAULT '',
  os_arch TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sys_assets_sys ON system_assets(system_id);
CREATE INDEX IF NOT EXISTS idx_sys_assets_agent ON system_assets(agent_id);

CREATE TABLE IF NOT EXISTS sbom_components (
  id TEXT PRIMARY KEY,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  source TEXT NOT NULL,                       -- import_cdx | import_spdx | agent_rpm | agent_dpkg | agent_win_reg | agent_jar | manual
  ecosystem TEXT NOT NULL,                    -- rpm | deb | maven | npm | pypi | go | windows_app | middleware | other
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  purl TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  install_path TEXT NOT NULL DEFAULT '',
  collected_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sbom_sys_name ON sbom_components(system_id, name);
CREATE INDEX IF NOT EXISTS idx_sbom_purl ON sbom_components(purl);

-- 管理端动态 8 位退出授权记录
CREATE TABLE IF NOT EXISTS exit_authorizations (
  id TEXT PRIMARY KEY,                        -- authId
  agent_id TEXT NOT NULL REFERENCES check_agents(id) ON DELETE CASCADE,
  approved_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'online',        -- online | offline_challenge
  challenge_code TEXT NOT NULL DEFAULT '',    -- 离线模式 6 位挑战码 C（防重放查重）
  code_hash TEXT NOT NULL,                    -- HMAC-SHA256 哈希
  attempts INTEGER NOT NULL DEFAULT 0,        -- 连续错 5 次立即置 locked
  status TEXT NOT NULL,                       -- pending | used | expired | locked | revoked
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exit_auth_agent ON exit_authorizations(agent_id, status, expires_at);

-- 检查端非常规退出与安全审计日志（数据库级只增不改约束）
CREATE TABLE IF NOT EXISTS agent_audit_events (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  event_type TEXT NOT NULL,                   -- abnormal_exit_attempt | guard_detected_kill | abnormal_offline | exit_code_wrong | exit_authorized | offline_exit_reported | host_shutdown | tamper_detected
  severity TEXT NOT NULL,                     -- critical | high | medium | info
  detail_json TEXT NOT NULL,
  notified INTEGER NOT NULL DEFAULT 0,
  occurred_at INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_agent_time ON agent_audit_events(agent_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_agent_recorded ON agent_audit_events(agent_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_agent_walseq ON agent_audit_events(
  agent_id,
  CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.walSequence') AS INTEGER) END
);
CREATE INDEX IF NOT EXISTS idx_audit_guard_walseq ON agent_audit_events(
  agent_id,
  CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.guardWalSequence') AS INTEGER) END
);
CREATE INDEX IF NOT EXISTS idx_audit_legacy_guard_walseq ON agent_audit_events(
  agent_id,
  CASE WHEN json_valid(detail_json) THEN CAST(json_extract(detail_json,'$.legacyWalSequence') AS INTEGER) END
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON agent_audit_events
BEGIN
  SELECT RAISE(ABORT, 'agent_audit_events is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON agent_audit_events
BEGIN
  SELECT RAISE(ABORT, 'agent_audit_events is append-only');
END;

-- ==================== 三、AI 安全排查全流程闭环领域 ====================
CREATE TABLE IF NOT EXISTS check_rules (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  probe_key TEXT,                             -- 映射到 Go 端只读探测白名单键名
  tags TEXT NOT NULL DEFAULT '[]',
  source_notice_id TEXT NOT NULL DEFAULT '',  -- 最新生效来源通知 ID（用于按上传时序解决规则冲突）
  source_filename TEXT NOT NULL DEFAULT '',   -- 最新生效来源文件名
  source_uploaded_at INTEGER NOT NULL DEFAULT 0, -- 最新生效来源文件上传时间戳（Unix ms）
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inspection_notices (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  source_filename TEXT NOT NULL,
  file_type TEXT NOT NULL,                    -- docx | pdf | txt | md
  file_sha256 TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  raw_text TEXT NOT NULL,
  extracted_json TEXT NOT NULL,
  parse_status TEXT NOT NULL,                 -- parsing | parsed | failed | confirmed
  parse_error TEXT,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inspection_campaigns (
  id TEXT PRIMARY KEY,
  notice_id TEXT REFERENCES inspection_notices(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  risk_type TEXT NOT NULL,
  scope_summary TEXT NOT NULL,
  deadline_at INTEGER,
  status TEXT NOT NULL,                       -- draft | matching | dispatched | collecting | summarizing | rectifying | closed
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS checklist_items (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  requirement TEXT NOT NULL,
  fill_guide TEXT NOT NULL,
  mapped_rule_id TEXT REFERENCES check_rules(id) ON DELETE SET NULL,
  probe_key TEXT,
  probe_params_json TEXT NOT NULL DEFAULT '{}',
  required_evidence TEXT NOT NULL DEFAULT 'text' -- text | screenshot | command_output | file
);
CREATE INDEX IF NOT EXISTS idx_checklist_cmp ON checklist_items(campaign_id, seq);

CREATE TABLE IF NOT EXISTS impact_matches (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  match_mode TEXT NOT NULL,                   -- deterministic_sbom | ai_semantic | manual
  confidence REAL NOT NULL,
  matched_components TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL,
  operator_decision TEXT NOT NULL DEFAULT 'pending', -- pending | confirmed_in | excluded
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_impact_cmp ON impact_matches(campaign_id, operator_decision);

CREATE TABLE IF NOT EXISTS campaign_dispatches (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  owner_id TEXT REFERENCES system_owners(id) ON DELETE SET NULL,
  agent_id TEXT REFERENCES check_agents(id) ON DELETE SET NULL,
  fill_token_hash TEXT UNIQUE NOT NULL,
  dispatch_channel TEXT NOT NULL,             -- im_and_agent | im_only | agent_only
  im_status TEXT NOT NULL DEFAULT 'pending',  -- pending | sent | failed | skipped_offline
  im_error TEXT,
  agent_job_status TEXT NOT NULL DEFAULT 'none', -- none | queued | running | done | failed
  fill_status TEXT NOT NULL DEFAULT 'pending',   -- pending | submitted | returned
  sent_at INTEGER,
  submitted_at INTEGER,
  deadline_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_dispatch_cmp ON campaign_dispatches(campaign_id);

CREATE TABLE IF NOT EXISTS inspection_results (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  dispatch_id TEXT NOT NULL REFERENCES campaign_dispatches(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  checklist_item_id TEXT NOT NULL REFERENCES checklist_items(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL,                  -- agent_auto | owner_manual | merged
  verdict TEXT NOT NULL,                      -- hit | clear | na | error
  evidence_text TEXT NOT NULL DEFAULT '',
  evidence_files TEXT NOT NULL DEFAULT '[]',
  ai_triage_flag TEXT NOT NULL DEFAULT 'pending', -- pending | verified | suspected_fp | suspected_fn | error
  ai_triage_reason TEXT NOT NULL DEFAULT '',
  ai_triage_confidence REAL NOT NULL DEFAULT 0,
  human_verdict TEXT,                         -- 人工复核终审结论
  human_reviewer TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  agent_job_req_id TEXT,
  agent_job_created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_results_triage ON inspection_results(campaign_id, ai_triage_flag);

CREATE TABLE IF NOT EXISTS remediation_tasks (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  result_id TEXT NOT NULL REFERENCES inspection_results(id) ON DELETE CASCADE,
  system_id TEXT NOT NULL REFERENCES business_systems(id) ON DELETE CASCADE,
  owner_id TEXT REFERENCES system_owners(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,                     -- critical | high | medium | low
  status TEXT NOT NULL,                       -- open | in_progress | pending_verify | verified_closed | overdue | disputed | escalated | accepted_risk
  dispute_reason TEXT,
  remediation_note TEXT,
  due_at INTEGER NOT NULL,
  remind_count INTEGER NOT NULL DEFAULT 0,
  last_reminded_at INTEGER,
  verified_by TEXT,
  closed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rem_due ON remediation_tasks(status, due_at);

CREATE TABLE IF NOT EXISTS remediation_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES remediation_tasks(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  agent_job_req_id TEXT
);

CREATE TABLE IF NOT EXISTS inspection_reports (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  markdown_content TEXT NOT NULL,
  html_content TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_by_role TEXT NOT NULL DEFAULT 'admin',
  scope_systems_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);

-- ==================== 四、断点续跑与离线零误差同步领域 ====================
CREATE TABLE IF NOT EXISTS llm_task_checkpoints (
  id TEXT PRIMARY KEY,
  task_kind TEXT NOT NULL,                    -- notice_extract | campaign_match | campaign_triage | campaign_report
  target_id TEXT NOT NULL,                    -- notice_id 或 campaign_id
  scope_hash TEXT NOT NULL DEFAULT 'global',  -- 操作人/范围摘要哈希，防越权串联与范围漂移
  status TEXT NOT NULL DEFAULT 'running',     -- running | paused_llm_offline | completed | failed
  total_units INTEGER NOT NULL DEFAULT 0,
  completed_units INTEGER NOT NULL DEFAULT 0,
  completed_keys_json TEXT NOT NULL DEFAULT '[]',
  payload_json TEXT NOT NULL DEFAULT '{}',
  last_error TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  lease_token TEXT NOT NULL DEFAULT '',
  lease_expires_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE(task_kind, target_id, scope_hash)
);
CREATE INDEX IF NOT EXISTS idx_llm_ckpt_status ON llm_task_checkpoints(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_llm_ckpt_target ON llm_task_checkpoints(target_id, task_kind);

CREATE TABLE IF NOT EXISTS agent_jobs (
  id TEXT PRIMARY KEY,                        -- reqId (UUID)
  agent_id TEXT NOT NULL REFERENCES check_agents(id) ON DELETE CASCADE,
  job_type TEXT NOT NULL,                     -- sbom_collect | readonly_probe
  payload_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  campaign_id TEXT REFERENCES inspection_campaigns(id) ON DELETE CASCADE,
  system_id TEXT REFERENCES business_systems(id) ON DELETE CASCADE,
  dispatch_id TEXT REFERENCES campaign_dispatches(id) ON DELETE CASCADE,
  checklist_item_id TEXT REFERENCES checklist_items(id) ON DELETE CASCADE,
  remediation_task_id TEXT REFERENCES remediation_tasks(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'queued',      -- queued | dispatched | completed | failed | cancelled_revoked
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  result_sha256 TEXT NOT NULL DEFAULT '',
  result_json TEXT,
  error_message TEXT,
  requested_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER,
  business_committed_at INTEGER NOT NULL DEFAULT 0,
  next_retry_at INTEGER NOT NULL DEFAULT 0,
  failure_kind TEXT NOT NULL DEFAULT '',
  manual_request INTEGER NOT NULL DEFAULT 0 CHECK(manual_request IN (0,1))
);
CREATE INDEX IF NOT EXISTS idx_agent_jobs_agent_status ON agent_jobs(agent_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_jobs_campaign ON agent_jobs(campaign_id, status);

-- Independent receipts survive every business-object FK cascade. They are not
-- business scan results: replay data is quarantined for administrator review.
CREATE TABLE IF NOT EXISTS agent_job_tombstones (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  job_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  campaign_id TEXT,
  system_id TEXT,
  dispatch_id TEXT,
  checklist_item_id TEXT,
  remediation_task_id TEXT,
  requested_by TEXT NOT NULL,
  prior_status TEXT NOT NULL,
  prior_result_sha256 TEXT NOT NULL DEFAULT '',
  prior_error_message TEXT,
  prior_business_committed_at INTEGER NOT NULL DEFAULT 0,
  capture_state TEXT NOT NULL DEFAULT 'awaiting_result' CHECK(capture_state IN ('awaiting_result','quarantined_success','quarantined_failure')),
  result_sha256 TEXT NOT NULL DEFAULT '',
  result_blob BLOB,
  result_error TEXT,
  result_bytes INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  deleted_at INTEGER NOT NULL,
  captured_at INTEGER NOT NULL DEFAULT 0,
  cause TEXT NOT NULL DEFAULT 'business_or_agent_deleted'
);
CREATE INDEX IF NOT EXISTS idx_agent_job_tombstones_agent ON agent_job_tombstones(agent_id, deleted_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_job_tombstones_state ON agent_job_tombstones(capture_state, deleted_at DESC);

CREATE TABLE IF NOT EXISTS agent_job_sequences (
  agent_id TEXT PRIMARY KEY,
  last_created_at INTEGER NOT NULL
);

-- No foreign keys: manually requested raw results remain reviewable even if
-- the Agent or an unrelated business object is later deleted.
CREATE TABLE IF NOT EXISTS agent_job_outputs (
  job_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  job_type TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK(outcome IN ('success','failure')),
  result_sha256 TEXT NOT NULL DEFAULT '',
  result_blob BLOB,
  result_error TEXT,
  result_bytes INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  captured_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_job_outputs_agent ON agent_job_outputs(agent_id,captured_at DESC);`;

function ensureColumn(db: DatabaseSync, table: string, column: string, definition: string): boolean {
	const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
	if (!cols.some((entry) => entry.name === column)) {
		db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
		return true;
	}
	return false;
}

export function openDatabase(path: string = DEFAULT_DATABASE_PATH): DatabaseSync {
	if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
	const db = new DatabaseSync(path);
	try {
		db.exec(SCHEMA_SQL);
		// Existing tokens stay shared: legacy issuance did not record whether a token was
		// single-device, so guessing from the number of enrolled agents could break them.
		ensureColumn(db, "agent_tokens", "bound_agent_id", "TEXT");
		ensureColumn(db, "check_rules", "source_notice_id", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_rules", "source_filename", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_rules", "source_uploaded_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "inspection_notices", "created_by", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "inspection_reports", "created_by_role", "TEXT NOT NULL DEFAULT 'admin'");
		ensureColumn(db, "inspection_reports", "scope_systems_json", "TEXT NOT NULL DEFAULT '[]'");
		ensureColumn(db, "llm_task_checkpoints", "lease_token", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "llm_task_checkpoints", "lease_expires_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "agent_jobs", "business_committed_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "agent_jobs", "remediation_task_id", "TEXT REFERENCES remediation_tasks(id) ON DELETE CASCADE");
		ensureColumn(db, "agent_jobs", "next_retry_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "agent_jobs", "failure_kind", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "agent_jobs", "manual_request", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "agent_job_tombstones", "payload_json", "TEXT NOT NULL DEFAULT '{}'");
		db.exec(`INSERT INTO agent_job_sequences(agent_id,last_created_at)
			SELECT agent_id,MAX(created_at) FROM agent_jobs WHERE 1 GROUP BY agent_id
			ON CONFLICT(agent_id) DO UPDATE SET last_created_at=MAX(last_created_at,excluded.last_created_at)`);
		db.exec(
			"CREATE INDEX IF NOT EXISTS idx_agent_jobs_agent_due ON agent_jobs(agent_id,status,next_retry_at,created_at)",
		);
		// Install this only after old agent_jobs tables gained all referenced
		// columns. A business FK cascade and its tombstone insert are one SQLite
		// transaction; an insertion failure aborts the deletion rather than lose
		// an unacknowledged reqId.
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_jobs_preserve_receipt
			BEFORE DELETE ON agent_jobs BEGIN
			INSERT INTO agent_job_tombstones (
				id,agent_id,job_type,payload_json,payload_sha256,campaign_id,system_id,dispatch_id,
				checklist_item_id,remediation_task_id,requested_by,prior_status,
				prior_result_sha256,prior_error_message,prior_business_committed_at,
				created_at,deleted_at,cause
			) VALUES (
				OLD.id,OLD.agent_id,OLD.job_type,OLD.payload_json,OLD.payload_sha256,OLD.campaign_id,
				OLD.system_id,OLD.dispatch_id,OLD.checklist_item_id,OLD.remediation_task_id,
				OLD.requested_by,OLD.status,OLD.result_sha256,OLD.error_message,
				OLD.business_committed_at,OLD.created_at,CAST(unixepoch('subsec')*1000 AS INTEGER),
				'business_or_agent_deleted'
			);
			END`);
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_jobs_no_retired_reqid
			BEFORE INSERT ON agent_jobs WHEN EXISTS (SELECT 1 FROM agent_job_tombstones WHERE id=NEW.id)
			BEGIN SELECT RAISE(ABORT, 'retired Agent reqId cannot be reused'); END`);
		// A captured receipt and its raw evidence must never be silently replaced
		// or removed. The only allowed update is the one-way first capture, with
		// all identity, original request and deletion provenance fields frozen.
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_job_tombstones_no_delete
			BEFORE DELETE ON agent_job_tombstones
			BEGIN SELECT RAISE(ABORT, 'Agent quarantine evidence is immutable'); END`);
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_job_tombstones_capture_once
			BEFORE UPDATE ON agent_job_tombstones WHEN
				OLD.capture_state != 'awaiting_result'
				OR NEW.capture_state NOT IN ('quarantined_success','quarantined_failure')
				OR NEW.id IS NOT OLD.id OR NEW.agent_id IS NOT OLD.agent_id
				OR NEW.job_type IS NOT OLD.job_type OR NEW.payload_json IS NOT OLD.payload_json
				OR NEW.payload_sha256 IS NOT OLD.payload_sha256
				OR NEW.campaign_id IS NOT OLD.campaign_id OR NEW.system_id IS NOT OLD.system_id
				OR NEW.dispatch_id IS NOT OLD.dispatch_id OR NEW.checklist_item_id IS NOT OLD.checklist_item_id
				OR NEW.remediation_task_id IS NOT OLD.remediation_task_id
				OR NEW.requested_by IS NOT OLD.requested_by OR NEW.prior_status IS NOT OLD.prior_status
				OR NEW.prior_result_sha256 IS NOT OLD.prior_result_sha256
				OR NEW.prior_error_message IS NOT OLD.prior_error_message
				OR NEW.prior_business_committed_at IS NOT OLD.prior_business_committed_at
				OR NEW.created_at IS NOT OLD.created_at OR NEW.deleted_at IS NOT OLD.deleted_at
				OR NEW.cause IS NOT OLD.cause
			BEGIN SELECT RAISE(ABORT, 'Agent quarantine evidence is immutable'); END`);
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_job_outputs_no_update
			BEFORE UPDATE ON agent_job_outputs
			BEGIN SELECT RAISE(ABORT, 'Agent manual output is immutable'); END`);
		db.exec(`CREATE TRIGGER IF NOT EXISTS trg_agent_job_outputs_no_delete
			BEFORE DELETE ON agent_job_outputs
			BEGIN SELECT RAISE(ABORT, 'Agent manual output is immutable'); END`);
		ensureColumn(db, "inspection_results", "agent_job_req_id", "TEXT");
		ensureColumn(db, "inspection_results", "agent_job_created_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "remediation_logs", "agent_job_req_id", "TEXT");
		db.exec(
			"CREATE UNIQUE INDEX IF NOT EXISTS idx_remediation_log_agent_job ON remediation_logs(agent_job_req_id) WHERE agent_job_req_id IS NOT NULL",
		);
		ensureColumn(db, "check_agents", "abnormal_acked_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "last_hello_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "wal_ack_sequence", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "wal_ack_signature", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_agents", "guard_secret_enc", "TEXT");
		ensureColumn(db, "check_agents", "guard_wal_ack_sequence", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "guard_wal_ack_signature", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_agents", "guard_provisioned_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "guard_last_heartbeat_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "guard_last_heartbeat_occurred_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "guard_last_heartbeat_nonce", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_agents", "guard_last_heartbeat_boot_id", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_agents", "guard_session_nonce", "TEXT NOT NULL DEFAULT ''");
		ensureColumn(db, "check_agents", "guard_stale_alerted_at", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "wal_ack_bytes", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "legacy_guard_wal_bytes", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "guard_quota_v2_migrated", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "legacy_guard_wal_ack_sequence", "INTEGER NOT NULL DEFAULT 0");
		ensureColumn(db, "check_agents", "legacy_guard_wal_ack_signature", "TEXT NOT NULL DEFAULT ''");
		if (ensureColumn(db, "check_agents", "guard_wal_bytes", "INTEGER NOT NULL DEFAULT 0")) {
			db.exec("UPDATE check_agents SET guard_quota_v2_migrated=0");
		}
		db.exec(`UPDATE check_agents SET guard_wal_bytes=(
				SELECT COALESCE(SUM(length(CAST(detail_json AS BLOB))),0) FROM agent_audit_events
				WHERE agent_id=check_agents.id AND json_valid(detail_json)
				AND json_extract(detail_json,'$.reportSource')='guard_http_v2'
			), legacy_guard_wal_bytes=(
				SELECT COALESCE(SUM(length(CAST(detail_json AS BLOB))),0) FROM agent_audit_events
				WHERE agent_id=check_agents.id AND json_valid(detail_json)
				AND json_extract(detail_json,'$.reportSource') IN ('guard_http','legacy_untrusted')
			), guard_quota_v2_migrated=1 WHERE guard_quota_v2_migrated=0`);
		// SQLite fires DELETE triggers for INSERT OR REPLACE only with recursive triggers enabled.
		// Without this, REPLACE could silently overwrite an append-only audit identity.
		db.exec("PRAGMA recursive_triggers=ON;");
		if (path !== ":memory:") chmodSync(path, 0o600);
		return db;
	} catch (error) {
		db.close();
		throw error;
	}
}
