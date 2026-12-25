// Generated from web/openapi.json by scripts/gen_ts_types.py. Do not edit by hand.

export interface AgentDto {
  cert_not_after: string
  created_at: string
  hostname: string
  id: string
  instance_count: number
  last_heartbeat_at: string | null
  revoked_at: string | null
  status: "online" | "offline" | "revoked"
  supported_adapters: string[]
}

export interface AgentListResponse {
  agents: AgentDto[]
  pending_tokens: JoinTokenSummaryDto[]
  server_time: string
}

export interface AuditCountsDto {
  acme: number
  agent: number
  all: number
  config: number
  deployment: number
  exceptions: number
  fencing: number
  override: number
}

export interface AuditLogDto {
  actor: string
  category: "acme" | "deployment" | "fencing" | "override" | "agent" | "config"
  created_at: string
  deployment_outcome: "verified" | "rolled_back" | "rejected_validation" | "skipped_stale" | null
  detail_json: Record<string, unknown>
  domain: string | null
  entity_id: string
  entity_type: string
  event_type: string
  id: string
  instance_id: string | null
  is_exception: boolean
  outcome_label: string
  summary: string
  tone: "ok" | "info" | "warn" | "error" | "stale" | "neutral"
}

export interface AuditLogPageDto {
  counts: AuditCountsDto
  items: AuditLogDto[]
  next_cursor: string | null
}

export interface AuthStatusResponse {
  auth_required: boolean
  authenticated: boolean
}

export interface CaaCheckRequest {
  ca_domain?: string | null
  expected_account_uri?: string | null
  identifier: string
}

export interface CaaCheckResponse {
  allowed: boolean
  dnssec_active: boolean
  effective_tag: string | null
  guidance: string[]
  identifier: string
  matched_domain: string | null
  reason: string | null
  records: CaaRecordDto[]
}

export interface CaaRecordDto {
  flags: number
  owner_name: string
  parameters: string[][]
  tag: string
  value: string
}

export interface CertificateDetailDto {
  adapter: string
  agent_hostname: string
  agent_id: string
  agent_status: "online" | "offline" | "revoked"
  ari_explanation_url: string | null
  ari_next_check_at: string | null
  ari_window_end: string | null
  ari_window_start: string | null
  audit_events: AuditLogDto[]
  ca_environment: string
  caa_check_enabled: boolean
  challenge_method: string
  challenges: ChallengeSummaryDto[]
  delegated_cname_target: string
  deployment_epoch: number
  deployment_outcome: "verified" | "rolled_back" | "rejected_validation" | null
  desired_generation: number
  has_pending_csr: boolean
  id: string
  identifiers: string[]
  issuance_status: "awaiting_csr" | "pending_dns" | "renewing" | "rate_limited" | "issued" | "failed"
  key_algorithm: "ecdsa-p256" | "rsa-2048"
  last_attempted_epoch: number
  last_deployment_logs: string | null
  last_error: string | null
  last_skipped_stale_at: string | null
  latest_issued_fingerprint_sha256: string | null
  latest_issued_revision: string | null
  lifecycle: LifecycleStepDto[]
  listen_address: string
  listen_port: number
  not_after: string | null
  observed_fingerprint_sha256: string | null
  observed_generation: number
  observed_revision: string | null
  order: OrderSummaryDto | null
  policy_id: string
  primary_domain: string
  rate_limit: RateLimitStatusDto
  rekey: boolean
  sni_hostname: string
  updated_at: string
}

export interface CertificateListResponse {
  items: CertificateSummaryDto[]
  server_time: string
}

export interface CertificateSummaryDto {
  adapter: string
  agent_hostname: string
  agent_id: string
  agent_status: "online" | "offline" | "revoked"
  ca_environment: string
  deployment_epoch: number
  deployment_outcome: "verified" | "rolled_back" | "rejected_validation" | null
  desired_generation: number
  has_pending_csr: boolean
  id: string
  identifiers: string[]
  issuance_status: "awaiting_csr" | "pending_dns" | "renewing" | "rate_limited" | "issued" | "failed"
  last_attempted_epoch: number
  last_error: string | null
  last_skipped_stale_at: string | null
  latest_issued_fingerprint_sha256: string | null
  latest_issued_revision: string | null
  listen_address: string
  listen_port: number
  not_after: string | null
  observed_fingerprint_sha256: string | null
  observed_generation: number
  observed_revision: string | null
  policy_id: string
  primary_domain: string
  sni_hostname: string
  updated_at: string
}

export interface CertificateWithPolicyCreateRequest {
  adapter?: string
  agent_id: string
  listen_address?: string
  listen_port?: number
  policy: PolicyCreateRequest
  sni_hostname: string
}

export interface ChallengeSummaryDto {
  challenge_type: string
  created_at: string
  dns_record_name: string
  dns_record_value: string
  id: string
  identifier: string
  last_error: string | null
  status: string
}

export interface DelegatedCnameRuleDto {
  source_suffix: string
  target_zone: string
}

export interface EnrollRequest {
  csr_pem: string
  hostname: string
  join_token: string
  supported_adapters?: string[]
}

export interface EnrollResponse {
  agent_ca_cert_pem: string
  agent_id: string
  cert_not_after: string
  client_cert_pem: string
}

export interface HTTPValidationError {
  detail?: ValidationError[]
}

export interface InstanceCreateRequest {
  adapter?: string
  agent_id: string
  listen_address?: string
  listen_port?: number
  policy_id: string
  sni_hostname: string
}

export interface JoinTokenCreateRequest {
  ttl_seconds?: number | null
}

export interface JoinTokenCreatedResponse {
  controller_url: string
  expires_at: string
  install_command: string
  join_token: string
  spki_pin_sha256: string | null
  token_id: string
}

export interface JoinTokenStatusDto {
  agent_connected: boolean
  bound_agent_id: string | null
  consumed_at: string | null
  expires_at: string
  token_id: string
}

export interface JoinTokenSummaryDto {
  bound_agent_id: string | null
  consumed_at: string | null
  created_at: string
  expires_at: string
  id: string
}

export interface LifecycleStepDto {
  detail: string
  id: "csr_generated" | "dns_01_verified" | "certificate_issued" | "config_check_passed" | "reloaded" | "tls_verified"
  label: string
  short_label: string
  state: "done" | "active" | "failed" | "skipped" | "pending"
  timestamp: string | null
}

export interface OrderSummaryDto {
  created_at: string
  expires_at: string | null
  id: string
  order_url: string
  replaces_cert_id: string | null
  status: string
}

export interface OutcomeCountsDto {
  pending: number
  rejected_validation: number
  rolled_back: number
  skipped_stale: number
  verified: number
}

export interface OverviewKpisDto {
  active_certificates: number
  failed_deployments: number
  offline_agents: number
  pending_dns_count: number
  rate_limited_count: number
  rejected_validation_count: number
  renewing_count: number
  rolled_back_count: number
  skipped_stale_instances: number
  upcoming_renewals: number
  verified_deployments: number
}

export interface OverviewResponse {
  agents: AgentDto[]
  attention_instances: CertificateSummaryDto[]
  kpis: OverviewKpisDto
  outcome_counts: OutcomeCountsDto
  recent_activity: AuditLogDto[]
  server_time: string
}

export interface PolicyCreateRequest {
  ca_environment: string
  caa_check_enabled?: boolean | null
  delegated_cname_target?: string | null
  identifiers: string[]
  key_algorithm?: "ecdsa-p256" | "rsa-2048"
  rekey?: boolean
}

export interface PolicyDto {
  ca_environment: string
  caa_check_enabled: boolean
  challenge_method: string
  created_at: string
  delegated_cname_target: string
  id: string
  identifiers: string[]
  key_algorithm: "ecdsa-p256" | "rsa-2048"
  rekey: boolean
  updated_at: string
}

export interface PolicyPatchRequest {
  ca_environment?: string | null
  caa_check_enabled?: boolean | null
  delegated_cname_target?: string | null
  identifiers?: string[] | null
  key_algorithm?: "ecdsa-p256" | "rsa-2048" | null
  rekey?: boolean | null
}

export interface ProviderSettingsDto {
  acme_configured: boolean
  acme_directory_url: string | null
  ca_domain: string
  caa_preflight_default_enabled: boolean
  cloudflare_api_token_configured: boolean
  cloudflare_zone_id: string | null
  delegated_cname_rules: DelegatedCnameRuleDto[]
  solver_configured: boolean
  updated_at: string | null
  webhook_configured: boolean
  webhook_url_masked: string | null
}

export interface ProviderSettingsUpdateRequest {
  caa_preflight_default_enabled?: boolean | null
  cloudflare_api_token?: string | null
  cloudflare_zone_id?: string | null
  delegated_cname_rules?: DelegatedCnameRuleDto[] | null
  webhook_url?: string | null
}

export interface RateLimitEntryDto {
  ari_exempt: boolean
  id: string
  issued_at: string
  operator_override: boolean
  order_id: string | null
}

export interface RateLimitOverrideRequest {
  enabled: boolean
}

export interface RateLimitStatusDto {
  blocked: boolean
  ca_environment: string
  entries: RateLimitEntryDto[]
  identifiers_hash: string
  limit: number
  override_by: string | null
  override_enabled: boolean
  override_granted_at: string | null
  retry_after_at: string | null
  used_count: number
  window_days: number
}

export interface ReenrollRequest {
  csr_pem: string
}

export interface ReenrollResponse {
  agent_ca_cert_pem: string
  agent_id: string
  cert_not_after: string
  client_cert_pem: string
}

export interface RetryDeployResponse {
  deployment_epoch: number
  instance_id: string
  notified: boolean
}

export interface SessionLoginRequest {
  token: string
}

export interface ValidationError {
  ctx?: Record<string, unknown>
  input?: unknown
  loc: (string | number)[]
  msg: string
  type: string
}

export interface WebhookTestResponse {
  error: string | null
  ok: boolean
  status_code: number | null
}
