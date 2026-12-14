import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  AnalysisConfig,
  AnalysisSettingsSnapshot,
  MemoryProfilingJob,
  MemoryMapLayout,
  MemoryProfilingSnapshot,
  MemoryProfilingTarget,
  ShareSettings,
  AnalyzerPackedStop,
  AgentSaveResult,
  AgentDetections,
  AgentDeployJob,
  AgentFleetEntry,
  AgentFleetMutation,
  AgentFleetSnapshot,
  EdrBlocklistResult, EdrSettingsSnapshot,
  EdrSnapshot,
  ArtifactExportJob,
  ArtifactLinks,
  ArtifactSettings,
  ArtifactsSnapshot,
  EndpointApplyResult,
  EndpointSnapshot,
  AnalyzerBuildJob,
  PipelineRunState,
  BuildHardening,
  BuildInspect,
  BuildJob,
  BuildOverview,
  BuildTestCatalogue,
  SampleFactoryCatalog,
  SampleGenerated,
  SampleInspect,
  SampleListing,
  SamplePackedVerdict,
  SamplePreview,
  SampleResourceKind,
  SampleResourcesMutation,
  SampleResourcesSnapshot,
  SampleShapeOptions,
  SampleUploadResult,
  UtilsOverview,
  DepRefresh,
  DynamicAnalysisSnapshot,
  DynamicTransport,
  EvidenceFiles,
  ClamdResults,
  ClamdResultDocument,
  ClamdPing,
  ClamdStatus,
  ClamdSubmitJob,
  ClamdSubmitStart,
  CTISettings,
  CTIListenerResult,
  CTIListenerStatus,
  CTIServerSettings,
  ComposeFile,
  ContainerList,
  DocsCatalog,
  LogList,
  LogSummary,
  LogTail,
  NetMap,
  Overview,
  PanelConfig,
  PipelineConfig,
  QilingGuestMetrics,
  QilingPing,
  QilingRootfsJob,
  QilingRuns,
  QilingSubmitInfo,
  QilingSubmitJob,
  QilingSubmitStart,
  QilingVmStatus,
  ServiceActionResult,
  Stats,
  SystemInfo,
  TraceMetrics,
  VmActionResult,
  VmList,
  VmMetrics,
} from './types'

// Every call is same-origin and relative. The dev server proxies /api to the
// Python panel, and in production Flask serves this bundle itself, so there is
// no base URL to configure and no CORS to reason about.
//
// Credentials are sent with `same-origin` so a successful login's session
// cookie is stored and replayed on subsequent calls. Without it the cookie is
// dropped and every poll would bounce on 401.

//
// The server keeps the last answer of its slow status routes, and hands it over
// at once to a caller that says an answer a few seconds old will do. Timed polls
// and a page's first draw say so, through `recent()`. A Refresh button, and the
// re-read after an action, do not: those wait for a real check.

let recentOk = false

/** Run one api call, accepting the server's last answer if it has one. */
export function recent<T>(call: () => Promise<T>): Promise<T> {
  // json() reads the flag before its first await, so it only ever applies to
  // the request this call starts.
  recentOk = true
  try {
    return call()
  } finally {
    recentOk = false
  }
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = recentOk && !init
    ? { 'X-Allow-Stale': '1' }
    : init?.headers
  // Every endpoint here is a live probe or a mutation. Letting the browser
  // reuse a GET from its cache is how the dashboard kept showing the old
  // .env addresses and the old service state after they had changed.
  const res = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...init,
    headers,
  })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) {
    const detail = body as { error?: string; detail?: string }
    throw new Error(detail.detail ?? detail.error ?? `HTTP ${res.status}`)
  }
  return body as T
}

const post = (path: string, body: unknown) =>
  json<{ ok: boolean }>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

export interface AuthState {
  required: boolean
  authorised: boolean
  loopback: boolean
}

/** Result of checking one user's password and IP decision against Supabase. */
export interface UserCredentialCheck {
  id_user: number
  username: string
  /** True when the candidate password matches the stored bcrypt digest. */
  password_ok: boolean
  /** False when the stored value is not a complete bcrypt digest. */
  hash_valid: boolean
  /** Whether the row carries a per-user pepper. */
  pepper_present: boolean
  decision: boolean | null
  stored_ip: string | null
  /** Address actually tested - the supplied one, else the stored one. */
  test_ip: string | null
  ip_ok: boolean
  /** True only when the password and the access gate both pass. */
  allowed: boolean
  detail: string
  reasons: string[]
}

/** Result of creating one CTI user. Digest and pepper are never returned. */
export interface UserCreated {
  id_user: number
  username: string
  ip_address: string | null
  decision: boolean | null
}

export const auth = {
  state: () => json<AuthState>('/api/auth/state'),
  login: (token: string) =>
    json<{ ok: boolean }>('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    }),
  logout: () => {
    lastSeen.clear()
    return json<{ ok: boolean }>('/api/auth/logout', { method: 'POST' })
  },
}

export const api = {
  overview: () => json<Overview>('/api/overview'),
  // Start/stop the three Python services the panel supervises. `key` is an
  // allowlist entry (analyzer | malapi | ml); anything else 404s before a
  // process is spawned. Long because `start` waits for the health check it
  // will be shown on - a "started" that the next poll contradicts is worse
  // than a slow answer.
  serviceAction: (key: string, action: 'start' | 'stop') =>
    json<ServiceActionResult>(
      `/api/services/${encodeURIComponent(key)}/${action}`,
      { method: 'POST' },
    ),
  config: () => json<PanelConfig>('/api/config'),
  // Pipelines, the phase catalog and the artifact/MEGA upload options - what the
  // analyzer will do, read from the YAML the analyzer itself reads. Static
  // config rather than live state, so it is polled slowly and refreshed by hand.
  analysisConfig: () => json<AnalysisConfig>('/api/analysis/config'),
  system: () => json<SystemInfo>('/api/system'),
  stats: () => json<Stats>('/api/stats'),
  logs: () => json<LogList>('/api/logs'),
  // The id is an opaque server-mangled handle, not a path, so it is safe to
  // interpolate without encoding - but encode anyway; it costs nothing.
  tail: (id: string, lines = 80) =>
    json<LogTail>(`/api/logs/${encodeURIComponent(id)}/tail?lines=${lines}`),
  // Level counts and a per-minute volume histogram over the same bounded
  // window the tail reads, so the header chips and the lines below them can
  // never disagree about what was counted.
  logSummary: (id: string, lines = 2000) =>
    json<LogSummary>(`/api/logs/${encodeURIComponent(id)}/summary?lines=${lines}`),
  // Native analyzer trace metrics. A separate endpoint because a trace is not a
  // log: it has no levels and no timestamps, only ENTER/LEAVE call-graph pairs.
  traceMetrics: (id: string) =>
    json<TraceMetrics>(`/api/trace/${encodeURIComponent(id)}`),
  containers: () => json<ContainerList>('/api/containers'),
  // Topology of the host, its networks, VMs and containers, as a graph.
  netmap: () => json<NetMap>('/api/netmap'),
  // Service endpoints and the endpoint agent. Only the Analyzer API can be
  // moved from here; MalAPI and the ML scorer are launched by the analyzer at
  // compiled addresses, so the snapshot reports them as fixed with the reason.
  endpoints: () => json<EndpointSnapshot>('/api/network/endpoints'),
  // The two writes below return the response BODY on 4xx instead of throwing.
  // "Port held by pid 77" and "not an address on this host" are answers this
  // form renders, and the generic helper would flatten them into a sentence and
  // drop the code and validation that the UI needs.
  applyEndpoint: async (
    key: string, host: string, port: number, restart: boolean,
  ) => {
    const res = await fetch(`/api/network/endpoints/${encodeURIComponent(key)}`, {
      method: 'PUT',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, port, restart }),
    })
    return await res.json().catch(
      () => ({ ok: false, key, code: 'failed', detail: `HTTP ${res.status}` }),
    ) as EndpointApplyResult
  },
  saveAgent: async (brokers: string, topic: string) => {
    const res = await fetch('/api/network/agent', {
      method: 'PUT',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ brokers, topic }),
    })
    return await res.json().catch(
      () => ({ ok: false, code: 'failed', detail: `HTTP ${res.status}` }),
    ) as AgentSaveResult
  },
  // Endpoint-agent heartbeats. The address book lives in the operator profile
  // (%APPDATA%/IAProject/agents.json), not the repo: which machines a console
  // watches is per-install. Probes are live HTTP calls, so this poll is slower
  // than the local ones.
  // The EDR queue and its runs. The four writes throw with the server's reason.
  edr: () => json<EdrSnapshot>('/api/edr'),
  edrAnalyse: (body: {
    sha256: string; dynamic: boolean; internet?: boolean; seconds?: number
  }) => post('/api/edr/analyse', body),
  edrStop: () => post('/api/edr/stop', {}),
  edrVerdict: (sha256: string, verdict: 'malicious' | 'benign', reason: string) =>
    post('/api/edr/verdict', { sha256, verdict, reason }),
  edrCommand: (body: { action: 'kill' | 'isolate' | 'release'; agent_id?: string; alert_id?: string }) =>
    post('/api/edr/command', body),
  edrShare: (run: string, on: boolean) => post('/api/edr/share', { run, on }),
  edrBlockHashes: (text: string) =>
    post('/api/edr/blocklist', { action: 'add', text }) as Promise<{ ok: boolean } & EdrBlocklistResult>,
  edrAllowHash: (sha256: string) => post('/api/edr/blocklist', { action: 'remove', sha256 }),
  edrUpload: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return json<{ ok: boolean; sha256: string }>('/api/edr/upload', { method: 'POST', body: form })
  },
  edrDismissAlert: (id: string) => post('/api/edr/alerts/dismiss', { id }),
  edrStartReceiver: (restart = false) => post('/api/edr/receiver', { restart }),
  edrSettings: () => json<EdrSettingsSnapshot>('/api/edr/settings'),
  saveEdrSettings: (patch: Record<string, unknown>) =>
    json<EdrSettingsSnapshot>('/api/edr/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  agentFleet: () => json<AgentFleetSnapshot>('/api/network/agents'),
  addAgent: async (name: string, url: string) => {
    const res = await fetch('/api/network/agents', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, url }),
    })
    return await res.json().catch(
      () => ({ ok: false, code: 'failed', error: `HTTP ${res.status}` }),
    ) as AgentFleetMutation
  },
  removeAgent: async (name: string) => {
    const res = await fetch(
      `/api/network/agents/${encodeURIComponent(name)}`,
      { method: 'DELETE', credentials: 'same-origin' },
    )
    return await res.json().catch(
      () => ({ ok: false, code: 'failed', error: `HTTP ${res.status}` }),
    ) as AgentFleetMutation
  },
  testAgent: async (url: string) => {
    const res = await fetch('/api/network/agents/test', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    })
    return await res.json().catch(
      () => ({ online: false, code: 'failed', detail: `HTTP ${res.status}` }),
    ) as AgentFleetEntry
  },
  agentDetections: (name: string, limit = 20) =>
    json<AgentDetections>(
      `/api/network/agents/${encodeURIComponent(name)}/detections?limit=${limit}`,
    ),
  /**
   * Pause ("stop") or resume ("start") one agent's scan loop via the agent's
   * POST /api/v1/control. Terminate is scan pause, not a service stop: a
   * stopped Windows service listens on nothing, so a remote start could
   * never bring it back. Paused agents keep their heartbeat, which is what
   * the Start button reads.
   */
  agentControl: async (name: string, action: 'stop' | 'start') => {
    const res = await fetch(
      `/api/network/agents/${encodeURIComponent(name)}/control`,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      },
    )
    return await res.json().catch(
      () => ({ ok: false, error: `HTTP ${res.status}` }),
    ) as { ok: boolean; scan_paused?: boolean; error?: string }
  },
  /**
   * Deploy the endpoint-agent installer for one agent: build (PyInstaller +
   * Inno Setup), stage the per-agent package, upload to MEGA, share the link.
   * Job-based, because the build runs for minutes. The refusal payload comes
   * back on 4xx rather than thrown so the button can name the blocker
   * (missing Inno Setup, no MEGA session, a build already running).
   */
  agentDeploy: async (name: string, port?: number) => {
    const res = await fetch('/api/network/agents/deploy', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(port ? { name, port } : { name }),
    })
    return await res.json().catch(
      () => ({ ok: false, error: `HTTP ${res.status}` }),
    ) as { ok: boolean; job_id?: string; agent?: string; error?: string;
           detail?: string }
  },
  /** The newest deploy job, so a reload reattaches and the link survives. */
  agentDeployCurrent: () =>
    json<AgentDeployJob | null>('/api/network/agents/deploy'),
  agentDeployJob: (jobId: string) =>
    json<AgentDeployJob>(
      `/api/network/agents/deploy/${encodeURIComponent(jobId)}`,
    ),
  // Every endpoint this lab exposes. The panel's own routes are introspected
  // from the live URL map server-side, so this is a reference that cannot drift
  // from the routes actually registered.
  docs: () => json<DocsCatalog>('/api/docs'),
  // ClamAV lives inside the analysis VM. Status and results are read-only
  // views; submission is the one action, and it has two transports: the SFTP
  // driver in python/clamd/ or the operator's TCP socket client in
  // panel/utils/socket_validator.py. It returns a job handle because an SFTP
  // deploy outlives an HTTP request.
  clamdStatus: () => json<ClamdStatus>('/api/clamd/status'),
  /**
   * Ask the guest whether clamav is running, through the VM utility server.
   * On demand only: this opens a socket, so the 10s status poll does not do it.
   */
  clamdPing: () => json<ClamdPing>('/api/clamd/ping', { method: 'POST' }),
  clamdResults: () => json<ClamdResults>('/api/clamd/results'),
  /** One result document, unmodified, for the JSON viewer. */
  clamdResult: (name: string) =>
    json<ClamdResultDocument>(`/api/clamd/results/${encodeURIComponent(name)}`),
  /** The scan in progress, or the last one, so a reload reattaches. */
  clamdCurrent: () =>
    json<ClamdSubmitJob | null>('/api/clamd/submit'),
  /** Poll a submission through the same job store as builds and utils. */
  clamdJob: (jobId: string) =>
    json<ClamdSubmitJob>(`/api/build/${encodeURIComponent(jobId)}`),
  /**
   * Upload one sample and start the scan. There is no transport argument: it
   * is read from config/dynamic_analysis.json, so the page cannot submit down
   * a path the Dynamic Analysis page does not record. The refusal payload is
   * returned rather than thrown so the caller can show `code`-specific wording
   * (config-error, transport-unavailable, too-large) instead of a status.
   */
  clamdSubmit: async (file: File):
    Promise<ClamdSubmitStart> => {
    const form = new FormData()
    form.append('file', file)
    const res = await fetch('/api/clamd/submit', {
      method: 'POST', credentials: 'same-origin', body: form,
    })
    return await res.json().catch(
      () => ({ ok: false, error: `HTTP ${res.status}` })) as ClamdSubmitStart
  },
  // The one transport a sample under dynamic analysis may use. Read on page
  // load and after a save, not polled: it is a standing policy, not telemetry.
  dynamicAnalysis: () => json<DynamicAnalysisSnapshot>('/api/dynamic-analysis/config'),
  setDynamicAnalysis: (patch: { communication?: DynamicTransport; socket_timeout?: number }) =>
    json<DynamicAnalysisSnapshot>('/api/dynamic-analysis/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  // Qiling emulation runs: summary.json + trace tail read out of each result
  // zip, plus rootfs/harness state. Also read-only.
  qilingRuns: () => json<QilingRuns>('/api/qiling/runs'),
  // VM status: VBoxManage + registration + power + TCP, same checks the
  // admin-terminal Qiling VM Control screen runs.
  qilingStatus: () => json<QilingVmStatus>('/api/qiling/status'),
  // Live CPU / RAM read from inside the running VM over SSH.
  qilingVmMetrics: () => json<QilingGuestMetrics>('/api/qiling/vm'),
  // Rootfs build is a long, interactive job (UAC prompt on the host), so it
  // returns a job handle to poll, not a synchronous result.
  qilingGenerateRootfs: () =>
    json<QilingRootfsJob>('/api/qiling/rootfs', { method: 'POST' }),
  /** Newest queued/running build, so a reload can reattach to its console. */
  qilingActiveRootfs: () =>
    json<{ job: QilingRootfsJob | null }>('/api/qiling/rootfs'),
  qilingRootfsJob: (jobId: string) =>
    json<QilingRootfsJob>(`/api/qiling/rootfs/${encodeURIComponent(jobId)}`),
  /**
   * The transport the Dynamic Analysis page selected, whether it can run, and
   * the run in progress (if any) so a reload reattaches instead of showing an
   * idle button over a live upload.
   */
  qilingSubmitInfo: () => json<QilingSubmitInfo>('/api/qiling/submit'),
  /** Ask the guest whether the Qiling service is alive, via the utility server. */
  qilingPing: () => json<QilingPing>('/api/qiling/ping', { method: 'POST' }),
  /** Poll a Qiling submission through the shared build job store. */
  qilingJob: (jobId: string) =>
    json<QilingSubmitJob>(`/api/build/${encodeURIComponent(jobId)}`),
  /**
   * Upload one PE and run it with Qiling. There is no transport argument: it is
   * read from config/dynamic_analysis.json, so this page cannot submit down a
   * path the Dynamic Analysis page does not record. The refusal payload is
   * returned rather than thrown so the caller can show `code`-specific wording.
   */
  qilingSubmit: async (
    file: File, timeout?: number, maxInsn?: number,
  ): Promise<QilingSubmitStart> => {
    const form = new FormData()
    form.append('file', file)
    if (timeout !== undefined) form.append('timeout', String(timeout))
    if (maxInsn !== undefined) form.append('max_insn', String(maxInsn))
    const res = await fetch('/api/qiling/submit', {
      method: 'POST', credentials: 'same-origin', body: form,
    })
    return await res.json().catch(
      () => ({ ok: false, error: `HTTP ${res.status}` })) as QilingSubmitStart
  },
  // project/service come from the allowlist the backend parses out of the
  // compose files, never from free text - a crafted URL to a 404, not a
  // docker command against an arbitrary container.
  containerAction: (project: string, service: string, action: 'start' | 'stop') =>
    json<{ ok: boolean; detail: string }>(
      `/api/containers/${encodeURIComponent(project)}/${encodeURIComponent(service)}/${action}`,
      { method: 'POST' },
    ),
  // A build runs for minutes and its log is the useful part, so this returns a
// job handle immediately and the UI polls containerBuildJob for output.
containerBuild: (project: string) =>
    json<{ ok: boolean; job_id: string; reused: boolean }>(
      `/api/containers/${encodeURIComponent(project)}/build`,
      { method: 'POST' },
    ),
  containerBuildJob: (jobId: string) =>
    json<BuildJob>(`/api/containers/build/${encodeURIComponent(jobId)}`),
  containerCompose: (project: string) =>
    json<ComposeFile>(
      `/api/containers/${encodeURIComponent(project)}/compose`,
    ),
  // Local evidence bundles, their MEGA copies, and the effective throughput
  // between consecutive uploads. Recovery and export are exposed separately:
  // recover downloads and verifies a remote bundle, export protects and pushes
  // a local one. `refresh` bypasses the server's 5-minute MEGA cache - the
  // Rescan button needs to see an upload that just happened, not one from five
  // minutes ago.
  artifacts: (remoteRoot?: string, refresh = false) => {
    const query = new URLSearchParams()
    if (remoteRoot) query.set('remote_root', remoteRoot)
    if (refresh) query.set('refresh', '1')
    const suffix = query.toString()
    return json<ArtifactsSnapshot>(`/api/artifacts${suffix ? `?${suffix}` : ''}`)
  },
  artifactSettings: () => json<ArtifactSettings>('/api/artifacts/settings'),
  ctiSettings: () => json<CTISettings>('/api/threat-intelligence/apis'),
  saveCtiSettings: (keys: Record<string, string | null>) =>
    json<CTISettings>('/api/threat-intelligence/apis', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keys }),
    }),
  ctiServerSettings: () =>
    json<CTIServerSettings>('/api/threat-intelligence/server'),
  saveCtiServerSettings: (settings: {
    ip?: string
    port?: number
    banned?: { name: string | null; hash: string | null }[]
  }) =>
    json<CTIServerSettings>('/api/threat-intelligence/server', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(settings),
    }),
  /**
   * Rebuild the CTI catalog and regenerate `server.py` + `index.html`.
   *
   * `pull` asks host_server to download every remote bundle first; the
   * default reuses whatever is already in `stix-server/exported_evidence`.
   */
  generateCtiServer: (pull = false) =>
    json<{
      ok: boolean
      returncode: number
      output: string[]
      catalog: string
      server: string
      index: string
      error?: string
    }>('/api/threat-intelligence/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pull }),
    }),
  // The generated server is not one of the panel's probed services, so it has
  // its own listener routes. `start` waits for /health; the result carries the
  // post-action status so the button and the badge cannot disagree.
  ctiListenerStatus: () =>
    json<CTIListenerStatus>('/api/threat-intelligence/listener'),
  controlCtiListener: (action: 'start' | 'stop') =>
    json<CTIListenerResult>(`/api/threat-intelligence/listener/${action}`, {
      method: 'POST',
    }),
  banBundles: (bundles: { name: string | null; hash: string | null }[]) =>
    json<{
      banned: { name: string | null; hash: string | null }[]
      skipped: unknown[]
      error: string | null
    }>('/api/threat-intelligence/ban-bundles', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bundles }),
    }),
  threatIntelligenceUsers: () =>
    json<{
      users: {
        id_user: number
        username: string
        password: string
        unique_peper: string
        created_at: string
        ip_address: string | null
        decision: boolean | null
        allowed: boolean
      }[]
    }>('/api/threat-intelligence/users'),
  createUser: (input: {
    username: string
    password: string
    ip: string
    decision?: 'allow' | 'block' | 'unset'
  }) =>
    json<UserCreated>('/api/threat-intelligence/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    }),
  toggleUserDecision: (id_user: number) =>
    json<{
      id_user: number
      decision: boolean | null
      allowed: boolean
    }>(`/api/threat-intelligence/users/${id_user}/toggle`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
    }),
  verifyUserCredentials: (
    id_user: number,
    password: string,
    ip_address?: string,
  ) =>
    json<UserCredentialCheck>(
      `/api/threat-intelligence/users/${id_user}/verify`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          password,
          ...(ip_address?.trim() ? { ip_address: ip_address.trim() } : {}),
        }),
      },
    ),
  artifactArchiveUrl: (name: string) =>
    `/api/artifacts/local/${encodeURIComponent(name)}/archive`,
  recoverArtifact: (name: string, remoteRoot = '/') =>
    json<{ ok: boolean; detail: string }>('/api/artifacts/recover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, remote_root: remoteRoot }),
    }),
  restoreArtifact: (name: string) =>
    json<{ ok: boolean; name: string; directory: string; detail: string }>(
      '/api/artifacts/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      }),
  evidenceFiles: (name: string) =>
    json<EvidenceFiles>(`/api/artifacts/local/${encodeURIComponent(name)}/evidence`),
  evidenceFileUrl: (name: string, path: string) =>
    `/api/artifacts/local/${encodeURIComponent(name)}/evidence/` +
    path.split('/').map(encodeURIComponent).join('/'),
  // The mirror of recover: push a bundle that is on disk up to MEGA. Job-based,
  // because sealing a large bundle and pushing it takes minutes and the log is
  // the useful part. Gated server-side on `upload_artifacts` in
  // config/artifacts.yaml, which is why this can come back 403.
  exportArtifact: (name: string, remoteRoot = '/') =>
    json<{ ok: boolean; job_id: string; reused: boolean }>('/api/artifacts/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, remote_root: remoteRoot }),
    }),
  artifactExportJob: (jobId: string) =>
    json<ArtifactExportJob>(`/api/artifacts/export/${encodeURIComponent(jobId)}`),
  /** Get (creating if needed) the public MEGA folder link for a remote bundle. */
  artifactLink: (name: string, remoteRoot = '/') =>
    json<{ ok: boolean; link: string; remote_path: string; account: string }>(
      '/api/artifacts/link',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, remote_root: remoteRoot }),
      },
    ),
  /** Read-only: the links that already exist, never creates one. */
  artifactLinks: (remoteRoot = '/') =>
    json<ArtifactLinks>(
      `/api/artifacts/links?remote_root=${encodeURIComponent(remoteRoot)}`,
    ),
  /** Revoke a bundle's public link. `deleted: false` means there was none. */
  deleteArtifactLink: (name: string, remoteRoot = '/') =>
    json<{
      ok: boolean
      deleted: boolean
      not_exported: boolean
      name: string
      remote_path: string
      account: string
    }>('/api/artifacts/link/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, remote_root: remoteRoot }),
    }),
  // Every registered VirtualBox machine with its address and live services.
  // One showvminfo per machine, so this is heavier than the netmap poll. Guest
  // metrics are already attached per machine from the cached SSH/SFTP
  // collection, so no extra request is needed to draw the gauges.
  vms: () => json<VmList>('/api/vms'),
  // Standalone metrics endpoint, for anything that wants the collector without
  // the whole fleet listing around it.
  vmMetrics: () => json<VmMetrics>('/api/vm-metrics'),
  // The machine name goes in the BODY, not the path. A VirtualBox machine name
  // is free text - it can contain slashes and spaces - so putting it in a URL
  // means encoding problems on the way out and a name that never got quoted on
  // the way in. The backend checks it against the registered list regardless.
  //
  // `headless` is only read for `start`. It is omitted from the body entirely
  // when true, so the default a server-side client would apply is exactly the
  // one being sent - the request for the common case is byte-identical to what
  // it was before this parameter existed.
  vmAction: (name: string, action: 'start' | 'stop', headless = true) =>
    json<VmActionResult>(`/api/vms/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, ...(action === 'start' && !headless ? { headless: false } : {}) }),
    }),

  // --- build: dependencies, artefacts, one build at a time ------------------
  //
  // One call for the overview because both halves answer the same question -
  // "can this be built right now?" - and two calls could render a green
  // toolchain beside a stale binary. startBuild is job-based for the same
  // reason the container build is: a full compile runs for minutes and the log
  // is the part worth watching.
  buildOverview: () => json<BuildOverview>('/api/build'),
  // On demand, because the stack half probes services that can be started
  // after the page is already open - a report computed at load time would keep
  // calling MalAPI down until a manual reload.
  checkBuildDeps: () =>
    json<DepRefresh>('/api/build/check-deps', { method: 'POST' }),
  startBuild: (clean = false) =>
    json<{ ok: boolean; job_id: string; command: string; clean: boolean }>(
      '/api/build', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clean }),
      }),
  buildJob: (jobId: string) =>
    json<AnalyzerBuildJob>(`/api/build/${encodeURIComponent(jobId)}`),
  // So a reload reattaches to a build that is already going, rather than
  // showing an idle panel while the compiler works.
  currentBuild: () => json<AnalyzerBuildJob | null>('/api/build/current'),

  // --- pipeline runs: watch the analyzer on a chosen sample ------------------
  //
  // One endpoint for the whole feature: the run in progress, or the most
  // recent finished one. Polling while running is the page's job (2s, the
  // build log's cadence); a reload reattaches rather than orphaning.
  pipelineRun: () => json<PipelineRunState | null>('/api/pipeline-run'),
  /**
   * `duration` is a maximum in seconds, or undefined for no limit. Omitted
   * rather than sent as 0: the server reads 0 as "below the 10s floor" and
   * refuses it, which is the right answer for a number nobody meant.
   *
   * `allowPacked` is the explicit packed override - the server refuses a
   * packed sample with `code: "sample-packed"` unless it is exactly true, and
   * says in `detail` what the analyzer's own packed stop will do to an
   * overridden run. A successful overridden start carries a `warning` when
   * that analyzer stop is on.
   */
  startPipelineRun: (pipeline: string, sample: string, duration?: number | null,
                     allowPacked = false) =>
    json<{ ok: boolean; job_id: string; command: string; pipeline: string;
           duration_sec?: number | null; packed?: SamplePackedVerdict | null;
           warning?: string | null; analyzer_packed_stop?: AnalyzerPackedStop;
           code?: string; error?: string; detail?: string }>(
      '/api/pipeline-run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pipeline, sample, duration: duration ?? null,
                             allow_packed: allowPacked }),
    }),
  stopPipelineRun: (jobId: string) =>
    json<{ ok: boolean; job_id: string; state: string }>(
      `/api/pipeline-run/${encodeURIComponent(jobId)}/stop`, { method: 'POST' }),
  /**
   * The Run a pipeline picker's choices: executables under the same sample
   * roots the run gate enforces, newest first. Metadata only - inspecting the
   * selected file is a separate call because a packed verdict reads it whole.
   */
  listSamples: () => json<SampleListing>('/api/build/samples'),
  /**
   * Upload an operator's own sample into samples/. Returns the refusal payload
   * instead of throwing so the caller can read `code` and offer the explicit
   * unscanned retry only when the scanner is the thing that refused.
   */
  uploadSample: async (file: File, allowUnscanned = false):
    Promise<SampleUploadResult> => {
    const form = new FormData()
    form.append('file', file)
    if (allowUnscanned) form.append('allow_unscanned', 'true')
    const res = await fetch('/api/build/samples/upload', {
      method: 'POST', credentials: 'same-origin', body: form,
    })
    return await res.json().catch(
      () => ({ ok: false, error: `HTTP ${res.status}` })) as SampleUploadResult
  },
  /**
   * Validate a typed sample path and describe it - same rules the run gate
   * applies server-side, so what this shows is what the gate will enforce:
   * size, mtime, the packed verdict, and the analyzer's own packed-stop state.
   */
  inspectSample: (path: string) =>
    json<SampleInspect>('/api/build/samples/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    }),

  // --- sample factory: compose a bait sample and compile it ------------------
  //
  // Templates, the checkbox vocabulary and the compiler state, so the Build
  // page can render the offer without inventing any of it.
  sampleTemplates: () =>
    json<SampleFactoryCatalog>('/api/build/sample/templates'),
  // The composed source text plus the noise pair it will carry. The preview
  // and the artefact agree because the pair is drawn here, not at generate.
  samplePreview: (language: string, template: string, features: string[],
                  encoding: string, sleepSeconds: number,
                  shape: SampleShapeOptions, seed?: number) =>
    json<SamplePreview>('/api/build/sample/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ language, template, features, encoding,
                             sleep_seconds: sleepSeconds, ...shape, seed }),
    }),
  generateSample: (language: string, template: string, features: string[],
                   options: {
                     name?: string
                     encoding: string
                     sleepSeconds: number
                     upx: boolean
                     virtualize: boolean
                     makefile: boolean
                     seed: number
                     shape: SampleShapeOptions
                   }) =>
    json<SampleGenerated>('/api/build/sample', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        language, template, features,
        name: options.name,
        encoding: options.encoding,
        sleep_seconds: options.sleepSeconds,
        upx: options.upx,
        virtualize: options.virtualize,
        makefile: options.makefile,
        seed: options.seed,
        ...options.shape,
      }),
    }),

  // Operator maintenance for the vendored stack: SBOM, the MalAPI rule
  // checkout, the YARA packs and yarGen-Go. One call for all four so the four
  // cards cannot describe four different moments.
  utilsOverview: () => json<UtilsOverview>('/api/utils'),
  // `options` carries per-utility switches: { ignore_compile_failures } for
  // the YARA check. The backend persists what it is given, so a reload of the
  // page shows the checkbox as the last run left it - a toggle that resets
  // itself teaches you to re-check nothing, which is worse than no toggle.
  runUtils: (ids: string[], options?: Record<string, unknown>) =>
    json<{ ok: boolean; job_id?: string; running?: string[]; error?: string }>(
      '/api/utils', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids, options: options ?? {} }),
    }),

  // The YARA card's checkbox. A dedicated endpoint rather than reusing a run:
  // the compile check is ~60s and a toggle that forces a minute of
  // compilation each flip would be switched off and stay off.
  setYaraOptions: (options: { ignore_compile_failures: boolean }) =>
    json<{ ok: boolean; ignore_compile_failures?: boolean; error?: string }>(
      '/api/utils/yara-check', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(options),
    }),

  // --- generator resources: value pools the sample factory draws from -------
  //
  // Definitions live in config/sample_resources.json, fetched values in the
  // panel cache. Every mutating call returns the fresh snapshot, so the page's
  // pools cannot disagree with the file for even one render.
  sampleResources: () => json<SampleResourcesSnapshot>('/api/utils/resources'),
  addSampleResource: (body: {
    label: string
    kind: SampleResourceKind
    url: string
    enabled?: boolean
    note?: string
    fetch?: boolean
  }) => json<SampleResourcesMutation>('/api/utils/resources', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }),
  updateSampleResource: (id: string, body: {
    label?: string
    kind?: SampleResourceKind
    url?: string
    enabled?: boolean
    note?: string
  }) => json<SampleResourcesMutation>(
    `/api/utils/resources/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  deleteSampleResource: (id: string) => json<SampleResourcesMutation>(
    `/api/utils/resources/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  // A failed fetch returns ok:false with the snapshot (HTTP 200): the page
  // needs the error AND the last good values, not just the error.
  refreshSampleResource: (id: string) => json<SampleResourcesMutation>(
    `/api/utils/resources/${encodeURIComponent(id)}/refresh`,
    { method: 'POST' }),

  // Provenance, freshness, validation and build configuration. One call,
  // because the three together are one verdict - "can I trust this binary?" -
  // and a page that fetched them separately could render a green check beside a
  // stale commit.
  buildInspect: () => json<BuildInspect>('/api/build/inspect'),

  // The hardening settings (config/hardening.json) and what the finished
  // binary actually carries. One call for the same reason as buildInspect:
  // the card answers "do the settings and the binary agree?", and two calls
  // could render the requested settings beside a binary built before them.
  buildHardening: () => json<BuildHardening>('/api/build/hardening'),
  // A partial write: only the keys in the patch move, and the response is the
  // same payload as the GET, so the card re-renders from what is on disk
  // rather than from what was asked for.
  setBuildHardening: (patch: Record<string, boolean>) =>
    json<BuildHardening>('/api/build/hardening', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),

  // The test catalogue, and the runner. Selection is explicit because the
  // entries are not equivalent: some write files, one runs the analyzer end to
  // end, and a single "Run tests" button cannot say which it is about to do.
  buildTests: () => json<BuildTestCatalogue>('/api/build/tests'),
  startBuildTests: (ids: string[]) =>
    json<{ ok: boolean; job_id?: string; running?: string[]; error?: string }>(
      '/api/build/tests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    }),

  // --- writing the analysis configuration -----------------------------------
  //
  // The only mutating calls in this client. Each one sends a fixed set of keys
  // the analyzer understands and nothing else - no arbitrary YAML crosses the
  // wire - and each is validated server-side with the rules the analyzer itself
  // enforces, so a bad edit is refused rather than left to fail at startup.
  // config/analysis.yaml - the settings that apply to every run. A null value
  // removes the key, which is how a setting goes back to following the
  // selected pipeline; that is a different outcome from writing false.
  analysisSettings: () => json<AnalysisSettingsSnapshot>('/api/analysis/settings'),
  setAnalysisSettings: (patch: Record<string, unknown>) =>
    json<{ ok: boolean; settings: AnalysisSettingsSnapshot }>('/api/analysis/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }),
  // config/memory_profiling.json: the VMMap option and its target.
  // Panel-owned, because the analyzer's C++ config loader rejects unknown keys
  // in config/analysis.yaml, and opening this page must not stop a run.
  memoryProfiling: () => json<MemoryProfilingSnapshot>('/api/analysis/memory-profiling'),
  setMemoryProfiling: (patch: {
    enabled?: boolean
    target?: MemoryProfilingTarget
    sample?: string | null
    keep_open?: boolean
  }) =>
    json<{ ok: boolean; snapshot: MemoryProfilingSnapshot }>(
      '/api/analysis/memory-profiling',
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      },
    ),
  runMemoryProfiling: (options: {
    target?: MemoryProfilingTarget
    sample?: string | null
    timeout?: number
  }) =>
    json<{ ok: boolean; job: MemoryProfilingJob }>(
      '/api/analysis/memory-profiling/run',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(options),
      },
    ),
  runGeneratedMemoryProfiling: (executable: string) =>
    json<{ ok: boolean; job: MemoryProfilingJob }>(
      '/api/analysis/memory-profiling/generated',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ executable }),
      },
    ),
  memoryProfilingJob: (jobId: string) =>
    json<{ ok: boolean; job: MemoryProfilingJob }>(
      `/api/analysis/memory-profiling/run/${encodeURIComponent(jobId)}`),
  memoryProfilingLayout: (jobId: string) =>
    json<{ ok: boolean; layout: MemoryMapLayout }>(
      `/api/analysis/memory-profiling/run/${encodeURIComponent(jobId)}/layout`),
  memoryProfilingSnapshotUrl: (jobId: string) =>
    `/api/analysis/memory-profiling/run/${encodeURIComponent(jobId)}/snapshot`,
  memoryProfilingCsvUrl: (jobId: string) =>
    `/api/analysis/memory-profiling/run/${encodeURIComponent(jobId)}/csv`,
  // config/share.json: the expiry applied to links created from Artifacts.
  // Panel-owned, because the analyzer never publishes a link.
  shareSettings: () => json<ShareSettings>('/api/analysis/share-settings'),
  setShareSettings: (linkExpire: string | null) =>
    json<{ ok: boolean; share: ShareSettings }>('/api/analysis/share-settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ link_expire: linkExpire }),
    }),
  setArtifactOptions: (options: {
    store_artifact?: boolean
    upload_artifacts?: boolean
    remote_root?: string
    timeout_seconds?: number
  }) =>
    json<{ ok: boolean; artifacts: AnalysisConfig['artifacts'] }>(
      '/api/analysis/artifact-options',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(options),
      },
    ),
  // --- the bundle-password resource -------------------------------------------
  //
  // The password never crosses these routes in a config write; the state
  // routes carry only presence and path, and the ONE response that contains
  // the value is a generate. Everything hangs off the operator password file
  // outside the repo, which upload.py reads by path at protection time.
  bundlePassword: () =>
    json<{ ok: boolean; present: boolean; path: string; error?: string | null }>(
      '/api/artifacts/bundle-password',
    ),
  setBundlePassword: (password: string) =>
    json<{ ok: boolean; present: boolean; path: string }>(
      '/api/artifacts/bundle-password',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      },
    ),
  /** The generated value is returned exactly once; the page shows it with a
   *  copy button and nothing ever echoes it again afterwards. `mode` selects
   *  the panel's PasswordGenerator: random characters or words + a tag. */
  generateBundlePassword: (length?: number, mode?: 'random' | 'stale') =>
    json<{ ok: boolean; password: string; shown_once: boolean; present: boolean; path: string }>(
      '/api/artifacts/bundle-password/generate',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...(length ? { length } : {}),
          ...(mode ? { mode } : {}),
        }),
      },
    ),
  clearBundlePassword: () =>
    json<{ ok: boolean; present: boolean; path: string }>(
      '/api/artifacts/bundle-password',
      { method: 'DELETE' },
    ),
  /** A `null` value clears the key from the block, whatever the option kind. */
  setPipelineEnvironment: (pipeline: string, environment: Record<string, boolean | number | string | null>) =>
    json<{ ok: boolean; pipeline: PipelineConfig }>('/api/analysis/pipeline/environment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pipeline, environment }),
    }),

  // The writable form of the yarGen decision. Edits the inline
  // `phases: [...]` list, inserting before `export` so the
  // generated rule file is part of the artifact set rather than written after it.
  setYaraGen: (pipeline: string, enabled: boolean) =>
    json<{ ok: boolean; pipeline?: PipelineConfig; error?: string }>(
      '/api/analysis/pipeline/yara-gen', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pipeline, enabled }),
    }),

  savePipeline: (name: string, content: string) =>
    json<{ ok: boolean; pipeline: PipelineConfig }>('/api/analysis/pipeline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, content }),
    }),
}

/**
 * Call `run` every `intervalMs` while somebody can see the page.
 *
 * A hidden tab is left alone and catches up the moment it is shown again. A
 * call that is still waiting is never joined by a second one: on a lab with a
 * powered-off VM the answers took longer than the interval, so requests piled
 * up behind each other. Returns the function that stops it.
 */
export function every(run: () => Promise<unknown>, intervalMs: number): () => void {
  let busy = false
  let last = Date.now()
  const step = async () => {
    if (busy || document.visibilityState !== 'visible') return
    busy = true
    last = Date.now()
    try {
      await recent(run)
    } catch {
      // Reported by the caller's own state; the next turn tries again.
    } finally {
      busy = false
    }
  }
  const id = window.setInterval(() => void step(), intervalMs)
  const shown = () => {
    if (Date.now() - last >= intervalMs) void step()
  }
  document.addEventListener('visibilitychange', shown)
  return () => {
    window.clearInterval(id)
    document.removeEventListener('visibilitychange', shown)
  }
}

// What each page showed last, so going back to it draws at once and corrects
// itself when the new answer lands. Keyed by the api function, whose identity
// is fixed; a call site that passes an inline arrow gets a new key every time
// and simply starts empty, as before.
const lastSeen = new Map<unknown, { at: number; data: unknown }>()
const LAST_SEEN_MS = 5 * 60_000
const LAST_SEEN_MAX = 40

function remembered<T>(fn: unknown): T | null {
  const hit = lastSeen.get(fn)
  return hit && Date.now() - hit.at < LAST_SEEN_MS ? (hit.data as T) : null
}

function remember(fn: unknown, data: unknown): void {
  lastSeen.delete(fn)
  lastSeen.set(fn, { at: Date.now(), data })
  if (lastSeen.size > LAST_SEEN_MAX) lastSeen.delete(lastSeen.keys().next().value)
}

// Poll a probe-returning endpoint, skipping ticks while the tab is hidden so a
// backgrounded tab is not holding six connection timeouts open every interval.
export function usePoll<T>(
  fn: () => Promise<T>,
  intervalMs: number,
): {
  data: T | null
  error: string | null
  loading: boolean
  refresh: () => void
  /**
   * Patch the current value without waiting for the next poll.
   *
   * A mutating action already knows its result - a toggle returns the new
   * decision - so waiting for the next interval to show it would leave the
   * table disagreeing with the confirmation written to the log.
   */
  mutate: (next: T | null | ((prev: T | null) => T | null)) => void
} {
  const [data, setData] = useState<T | null>(() => remembered<T>(fn))
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(data === null)
  const [tick, setTick] = useState(0)

  // `fn` is held in a ref rather than listed as an effect dependency, and that
  // is the whole point of this hook.
  //
  // Listing it was a live bug: any caller passing an inline arrow - including
  // one that needs an argument, like this page's ?refresh=1 - produced a new
  // function identity on every render. The effect depends on it, so the effect
  // re-ran, which set state, which re-rendered, which made a new `fn` again.
  // The result was not "polling every intervalMs" but polling in a tight loop
  // as fast as the endpoint would answer, which looked exactly like values
  // updating far too fast. The interval was never being respected.
  //
  // A ref makes the call site free to be whatever reads best without changing
  // when this hook fetches. The latest closure is always the one called.
  const fnRef = useRef(fn)
  fnRef.current = fn

  useEffect(() => {
    let cancelled = false
    const run = async () => {
      const call = fnRef.current
      try {
        const next = await call()
        if (!cancelled) {
          remember(call, next)
          setData(next)
          setError(null)
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e))
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    // Pressing Refresh asks for a real check; opening the page does not.
    void (tick === 0 ? recent(run) : run())
    const stop = every(run, intervalMs)
    return () => {
      cancelled = true
      stop()
    }
    // `tick` is the manual-refresh lever.
  }, [intervalMs, tick])

  const refresh = useCallback(() => setTick((t) => t + 1), [])
  return { data, error, loading, refresh, mutate: setData }
}