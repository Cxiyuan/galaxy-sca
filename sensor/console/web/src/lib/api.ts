// Typed client for the galaxy-console v1 API (see 管理端开发契约 §3).

export type JobAction =
  | "check"
  | "prepare"
  | "render"
  | "rules"
  | "up"
  | "down"
  | "restart"

export type JobStatus = "running" | "succeeded" | "failed" | "canceled"

export type LogService = "zeek" | "suricata" | "rules-sync"

export interface HealthInfo {
  status: string
  version: string
  time: string
}

export interface SessionInfo {
  authenticated: boolean
  version: string
  read_only: boolean
  actions_enabled: boolean
  collector_bin: string
  collector_available: boolean
  config_path: string
}

export interface ConfigSummary {
  sensor_name: string
  monitor_interface: string
  management_interface: string
  mtu: number
  workers: number
  zeek_fanout_id: number
  suricata_fanout_id: number
  zeek_image: string
  suricata_image: string
  state_dir: string
  log_root: string
  capture_loss_warn_pct: number
  capture_loss_crit_pct: number
}

export interface ZeekReport {
  available: boolean
  percent_lost: number
  gaps: number
  acks: number
  source: string
  err: string
}

export interface SuricataReport {
  available: boolean
  kernel_packets: number
  kernel_drops: number
  errors: number
  trunc_pkt: number
  reassembly_gaps: number
  err: string
}

export interface NICReport {
  interface: string
  drops: Record<string, number>
  err: string
}

export interface HealthReport {
  timestamp: string
  zeek: ZeekReport
  suricata: SuricataReport
  nic: NICReport
  healthy: boolean
  problems: string[]
  errors: string[]
}

export interface ContainerStatus {
  service: string
  name: string
  state: string
  health: string
  exit_code: number
}

export interface JobSummary {
  id: string
  action: JobAction
  status: JobStatus
  started_at: string
  finished_at: string | null
  exit_code: number | null
  error: string
}

export interface Job extends JobSummary {
  output: string
}

export interface Overview {
  version: string
  timestamp: string
  config_path: string
  config_valid: boolean
  config_error: string
  config_summary: ConfigSummary | null
  status: HealthReport | null
  status_error: string
  containers: ContainerStatus[] | null
  containers_error: string
  actions_enabled: boolean
  read_only: boolean
  running_job: JobSummary | null
}

export interface StatusResponse {
  report: HealthReport | null
  error: string
}

export interface ContainersResponse {
  containers: ContainerStatus[] | null
  error: string
}

export interface LogsResponse {
  service: string
  tail: number
  content: string
  error: string
}

export interface SensorConfig {
  name: string
  monitor_interface: string
  management_interface: string
  mtu: number
  promisc: boolean
  disable_offloads: boolean
}

export interface FanoutConfig {
  zeek_id: number
  suricata_id: number
}

export interface CaptureCPUConfig {
  management: number[]
  zeek: number[]
  suricata: number[]
}

export interface CaptureConfig {
  workers: number
  memory_budget_pct: number
  bpf: string
  snaplen: number
  community_id: boolean
  defrag: boolean
  fanout: FanoutConfig
  cpu: CaptureCPUConfig
  irq_cpus: number[]
}

export interface ZeekConfig {
  image: string
  buffer_size: number
}

export interface SuricataConfig {
  image: string
  rules_image: string
  ring_size: number
  block_size: number
  buffer_size: number
  checksum_checks: string
}

export interface EnginesConfig {
  zeek: ZeekConfig
  suricata: SuricataConfig
}

export interface LogsConfig {
  root: string
  zeek: string
  suricata: string
  state: string
}

export interface RuntimeConfig {
  engine: string
  project_name: string
}

export interface HealthConfig {
  capture_loss_warn_pct: number
  capture_loss_crit_pct: number
}

export interface CollectorConfig {
  version: number
  sensor: SensorConfig
  capture: CaptureConfig
  engines: EnginesConfig
  logs: LogsConfig
  runtime: RuntimeConfig
  health: HealthConfig
}

export interface ConfigResponse {
  path: string
  yaml: string
  config: CollectorConfig | null
  valid: boolean
  error: string
  updated_at: string | null
  backup_available: boolean
}

export interface ValidateResponse {
  valid: boolean
  error: string
  details?: string[] | null
}

export interface RenderArtifact {
  path: string
  mode: number
  content: string
}

export interface RenderResponse {
  valid: boolean
  error: string
  artifacts: RenderArtifact[] | null
  compose: string
}

export interface JobsResponse {
  jobs: JobSummary[]
  running: JobSummary | null
}

export interface JobResponse {
  job: Job
}

export interface CreateJobResponse {
  job: JobSummary
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly details: string[]

  constructor(status: number, code: string, message: string, details: string[] = []) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.code = code
    this.details = details
  }
}

interface ErrorPayload {
  error?: {
    code?: string
    message?: string
    details?: string[] | null
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE"
  body?: unknown
  token?: string | null
}

const TOKEN_STORAGE_KEY = "galaxy-console-token"

let memoryToken: string | null = null

let unauthorizedHandler: (() => void) | null = null

export function getToken(): string | null {
  if (memoryToken) {
    return memoryToken
  }
  try {
    const stored = window.sessionStorage.getItem(TOKEN_STORAGE_KEY)
    if (stored) {
      memoryToken = stored
    }
    return stored
  } catch {
    return null
  }
}

export function saveToken(token: string): void {
  memoryToken = token
  try {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token)
  } catch {
    // Storage may be unavailable (private mode); the in-memory token still works.
  }
}

export function clearToken(): void {
  memoryToken = null
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY)
  } catch {
    // Ignore storage access errors.
  }
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET"
  const token = options.token === undefined ? getToken() : options.token
  const headers = new Headers({ Accept: "application/json" })
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json")
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`)
  }

  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      cache: "no-store",
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    })
  } catch {
    throw new ApiError(
      0,
      "network_error",
      "无法连接管理服务，请确认 galaxy-console 正在运行且网络可达。"
    )
  }

  if (response.status === 401) {
    clearToken()
    unauthorizedHandler?.()
  }

  if (!response.ok) {
    let code = "http_error"
    let message = `请求失败（HTTP ${response.status}）`
    let details: string[] = []
    const text = await response.text()
    if (text) {
      try {
        const payload = JSON.parse(text) as ErrorPayload
        if (payload && typeof payload === "object" && payload.error) {
          code = payload.error.code ?? code
          message = payload.error.message || message
          details = payload.error.details ?? []
        }
      } catch {
        const snippet = text.length > 200 ? `${text.slice(0, 200)}…` : text
        message = `${message}：${snippet}`
      }
    }
    throw new ApiError(response.status, code, message, details)
  }

  if (response.status === 204) {
    return undefined as unknown as T
  }

  const text = await response.text()
  if (!text) {
    return undefined as unknown as T
  }
  try {
    return JSON.parse(text) as T
  } catch {
    throw new ApiError(response.status, "invalid_response", "服务返回了无法解析的响应。")
  }
}

export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message
  }
  if (error instanceof Error) {
    return error.message
  }
  return "发生未知错误。"
}

export function errorDetails(error: unknown): string[] {
  return error instanceof ApiError ? error.details : []
}

export const api = {
  health(): Promise<HealthInfo> {
    return request<HealthInfo>("/health", { token: null })
  },

  session(token?: string): Promise<SessionInfo> {
    return request<SessionInfo>("/session", token === undefined ? {} : { token })
  },

  overview(): Promise<Overview> {
    return request<Overview>("/overview")
  },

  status(): Promise<StatusResponse> {
    return request<StatusResponse>("/status")
  },

  containers(): Promise<ContainersResponse> {
    return request<ContainersResponse>("/containers")
  },

  logs(service: LogService, tail: number): Promise<LogsResponse> {
    const query = new URLSearchParams({ service, tail: String(tail) })
    return request<LogsResponse>(`/logs?${query.toString()}`)
  },

  getConfig(): Promise<ConfigResponse> {
    return request<ConfigResponse>("/config")
  },

  validateConfig(yaml: string): Promise<ValidateResponse> {
    return request<ValidateResponse>("/config/validate", {
      method: "POST",
      body: { yaml },
    })
  },

  renderConfig(yaml: string): Promise<RenderResponse> {
    return request<RenderResponse>("/config/render", {
      method: "POST",
      body: { yaml },
    })
  },

  saveConfig(yaml: string): Promise<ConfigResponse> {
    return request<ConfigResponse>("/config", {
      method: "PUT",
      body: { yaml },
    })
  },

  createJob(action: JobAction): Promise<CreateJobResponse> {
    return request<CreateJobResponse>("/jobs", {
      method: "POST",
      body: { action },
    })
  },

  listJobs(): Promise<JobsResponse> {
    return request<JobsResponse>("/jobs")
  },

  getJob(id: string): Promise<JobResponse> {
    return request<JobResponse>(`/jobs/${encodeURIComponent(id)}`)
  },

  async cancelJob(id: string): Promise<void> {
    await request<unknown>(`/jobs/${encodeURIComponent(id)}/cancel`, { method: "POST" })
  },
}
