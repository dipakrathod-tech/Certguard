import type {
  AgentDto,
  AgentListResponse,
  AuditLogPageDto,
  AuthStatusResponse,
  CaaCheckRequest,
  CaaCheckResponse,
  CertificateDetailDto,
  CertificateListResponse,
  CertificateWithPolicyCreateRequest,
  InstanceCreateRequest,
  JoinTokenCreatedResponse,
  JoinTokenStatusDto,
  OverviewResponse,
  PolicyCreateRequest,
  PolicyDto,
  ProviderSettingsDto,
  ProviderSettingsUpdateRequest,
  RateLimitStatusDto,
  RetryDeployResponse,
  WebhookTestResponse,
} from "@/lib/schema"

export class ApiError extends Error {
  status: number
  detail: string

  constructor(status: number, detail: string) {
    super(detail)
    this.status = status
    this.detail = detail
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  })
  if (!response.ok) {
    let detail = `HTTP ${response.status}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === "string" && body.detail) {
        detail = body.detail
      } else if (body.detail !== undefined) {
        detail = JSON.stringify(body.detail)
      }
    } catch {}
    throw new ApiError(response.status, detail)
  }
  return (await response.json()) as T
}

export const api = {
  getAuthStatus: () => requestJson<AuthStatusResponse>("/api/auth/status"),

  signIn: (token: string) =>
    requestJson<AuthStatusResponse>("/api/auth/session", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  signOut: () =>
    requestJson<AuthStatusResponse>("/api/auth/session", {
      method: "DELETE",
    }),

  getOverview: () => requestJson<OverviewResponse>("/api/overview"),

  listCertificates: (params?: {
    q?: string
    filter?: "all" | "attention" | "renewing"
  }) => {
    const search = new URLSearchParams()
    if (params?.q) search.set("q", params.q)
    if (params?.filter && params.filter !== "all") search.set("filter", params.filter)
    const qs = search.toString()
    return requestJson<CertificateListResponse>(
      qs ? `/api/certificates?${qs}` : "/api/certificates",
    )
  },

  getCertificateDetail: (instanceId: string) =>
    requestJson<CertificateDetailDto>(
      `/api/certificates/${encodeURIComponent(instanceId)}`,
    ),

  createPolicy: (payload: PolicyCreateRequest) =>
    requestJson<PolicyDto>("/api/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  createCertificateInstance: (payload: InstanceCreateRequest) =>
    requestJson<CertificateDetailDto>("/api/certificates", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  createCertificateWithPolicy: (payload: CertificateWithPolicyCreateRequest) =>
    requestJson<CertificateDetailDto>("/api/certificates/with-policy", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  retryDeploy: (instanceId: string) =>
    requestJson<RetryDeployResponse>(
      `/api/certificates/${encodeURIComponent(instanceId)}/retry-deploy`,
      { method: "POST" },
    ),

  setRateLimitOverride: (instanceId: string, enabled: boolean) =>
    requestJson<RateLimitStatusDto>(
      `/api/certificates/${encodeURIComponent(instanceId)}/rate-limit-override`,
      {
        method: "PUT",
        body: JSON.stringify({ enabled }),
      },
    ),

  listAgents: () => requestJson<AgentListResponse>("/api/agents"),

  createJoinToken: (ttlSeconds?: number) =>
    requestJson<JoinTokenCreatedResponse>("/api/agents/join-tokens", {
      method: "POST",
      body: JSON.stringify(ttlSeconds ? { ttl_seconds: ttlSeconds } : {}),
    }),

  getJoinTokenStatus: (tokenId: string) =>
    requestJson<JoinTokenStatusDto>(
      `/api/agents/join-tokens/${encodeURIComponent(tokenId)}`,
    ),

  revokeAgent: (agentId: string) =>
    requestJson<AgentDto>(`/api/agents/${encodeURIComponent(agentId)}/revoke`, {
      method: "POST",
    }),

  getProviders: () => requestJson<ProviderSettingsDto>("/api/providers"),

  updateProviders: (payload: ProviderSettingsUpdateRequest) =>
    requestJson<ProviderSettingsDto>("/api/providers", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  runCaaCheck: (payload: CaaCheckRequest) =>
    requestJson<CaaCheckResponse>("/api/providers/caa-check", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  testWebhook: () =>
    requestJson<WebhookTestResponse>("/api/providers/webhook/test", {
      method: "POST",
    }),

  listAuditLogs: (params: {
    q?: string
    category?: string
    outcome?: string | null
    cursor?: string | null
    limit?: number
  }) => {
    const search = new URLSearchParams()
    if (params.q) search.set("q", params.q)
    if (params.category && params.category !== "all") {
      search.set("category", params.category)
    }
    if (params.outcome) search.set("outcome", params.outcome)
    if (params.cursor) search.set("cursor", params.cursor)
    search.set("limit", String(params.limit ?? 100))
    return requestJson<AuditLogPageDto>(`/api/audit-logs?${search.toString()}`)
  },

  auditExportUrl: (params: {
    q?: string
    category?: string
    outcome?: string | null
  }) => {
    const search = new URLSearchParams()
    if (params.q) search.set("q", params.q)
    if (params.category && params.category !== "all") {
      search.set("category", params.category)
    }
    if (params.outcome) search.set("outcome", params.outcome)
    const qs = search.toString()
    return qs ? `/api/audit-logs/export?${qs}` : "/api/audit-logs/export"
  },
}
