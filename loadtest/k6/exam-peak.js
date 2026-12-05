// Exam-peak load test (SRS M09-03): 500 virtual users, 2 min ramp-up, 5 min hold, 1 min ramp-down.
// LOCAL ONLY. Target: the nginx container on the compose edge network, with the loadtest overlay
// (deploy/compose/loadtest.yml). Never point this at a production host. Steps: loadtest/README.md.
//
// Each VU owns one pre-minted session (loadtest/out/sessions.json, written by mint_loadtest_sessions). Once per VU
// it sets the two session cookies, fetches a CSRF token and calls POST /auth/refresh/ to obtain an access token;
// every iteration then reads one student endpoint, and 10% of iterations also load the SPA shell and its assets
// (page_load_ms approximates a page load: the sum of the requests in one batch, with no browser rendering).
import http from 'k6/http'
import { check, sleep } from 'k6'
import { SharedArray } from 'k6/data'
import { Trend } from 'k6/metrics'

const BASE = 'https://nginx:8443'
const PUBLIC_HOST = 'localhost:8443' // what Django's ALLOWED_HOSTS and CSRF_TRUSTED_ORIGINS know
const PUBLIC_ORIGIN = 'https://localhost:8443'
const API = `${BASE}/api/v1`
const SESSION_COOKIE = '__Host-sl_session'
const REFRESH_COOKIE = '__Host-refresh_token'

const sessions = new SharedArray('sessions', () => JSON.parse(open('/scripts/out/sessions.json')))
const pageLoad = new Trend('page_load_ms', true)

const STUDENT_PATHS = [
  '/auth/me/',
  '/academics/my/enrolments/',
  '/assessment/my/grades/',
  '/records/my/transcript/',
  '/records/my/progress/',
]

export const options = {
  insecureSkipTLSVerify: true, // local self-signed certificate only
  userAgent: 'SecureLearn-k6/1.0', // must match the User-Agent the sessions were minted for (device binding)
  noCookiesReset: true, // the session cookies must survive between iterations
  scenarios: {
    exam_peak: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '2m', target: 500 },
        { duration: '5m', target: 500 },
        { duration: '1m', target: 0 },
      ],
      gracefulRampDown: '30s',
    },
  },
  thresholds: {
    'http_req_duration{kind:api}': ['med<300', 'p(95)<1000'],
    http_req_failed: ['rate<0.01'],
    page_load_ms: ['med<2000'],
    checks: ['rate>0.99'],
  },
}

// Per-VU state (each VU has its own JavaScript runtime).
let ready = false
let csrf = ''
let token = ''

function baseHeaders() {
  return { Host: PUBLIC_HOST, Origin: PUBLIC_ORIGIN, Accept: 'application/json' }
}

function refresh() {
  const res = http.post(`${API}/auth/refresh/`, null, {
    headers: { ...baseHeaders(), 'X-CSRFToken': csrf },
    tags: { kind: 'auth' },
  })
  const ok = check(res, { 'refresh 200': (r) => r.status === 200 })
  if (ok) token = res.json('access_token')
  return ok
}

function setup() {
  const mine = sessions[(__VU - 1) % sessions.length]
  const jar = http.cookieJar()
  jar.set(BASE, SESSION_COOKIE, mine.session, { path: '/', secure: true, http_only: true })
  jar.set(BASE, REFRESH_COOKIE, mine.refresh, { path: '/', secure: true, http_only: true })
  const res = http.get(`${API}/csrf/`, { headers: baseHeaders(), tags: { kind: 'auth' } })
  if (!check(res, { 'csrf 200': (r) => r.status === 200 })) return false
  csrf = res.json('csrfToken')
  return refresh()
}

function apiGet(path) {
  const params = () => ({
    headers: { ...baseHeaders(), Authorization: `Bearer ${token}` },
    tags: { kind: 'api' },
  })
  let res = http.get(`${API}${path}`, params())
  if (res.status === 401 && refresh()) res = http.get(`${API}${path}`, params()) // expired access token: refresh once
  check(res, { [`GET ${path} 200`]: (r) => r.status === 200 })
}

function loadPage() {
  const started = Date.now()
  const shell = http.get(`${BASE}/`, { headers: { Host: PUBLIC_HOST }, tags: { kind: 'page' } })
  if (!check(shell, { 'shell 200': (r) => r.status === 200 })) return
  const assets = new Set()
  for (const m of shell.body.matchAll(/<(?:script|link)\b[^>]*\b(?:src|href)="(\/assets\/[^"]+)"/g)) assets.add(m[1])
  if (assets.size > 0) {
    http.batch([...assets].map((p) => ['GET', `${BASE}${p}`, null, { headers: { Host: PUBLIC_HOST }, tags: { kind: 'page' } }]))
  }
  pageLoad.add(Date.now() - started)
}

export default function () {
  if (!ready) {
    ready = setup()
    if (!ready) {
      sleep(5)
      return
    }
  }
  apiGet(STUDENT_PATHS[Math.floor(Math.random() * STUDENT_PATHS.length)])
  if (Math.random() < 0.1) loadPage()
  sleep(1 + Math.random() * 2)
}

function line(name, m) {
  const v = m && m.values ? m.values : {}
  const f = (x) => (typeof x === 'number' ? x.toFixed(1) : 'n/a')
  return `${name}: med=${f(v.med)} p95=${f(v['p(95)'])} max=${f(v.max)}`
}

export function handleSummary(data) {
  const date = new Date().toISOString().slice(0, 10)
  const metrics = data.metrics
  const thresholds = Object.entries(metrics)
    .filter(([, m]) => m.thresholds)
    .flatMap(([name, m]) => Object.entries(m.thresholds).map(([expr, t]) => `${t.ok ? 'PASS' : 'FAIL'} ${name} ${expr}`))
  const text = [
    `SecureLearn exam-peak load test, ${date}`,
    line('http_req_duration{kind:api} (ms)', metrics['http_req_duration{kind:api}']),
    line('page_load_ms (ms)', metrics.page_load_ms),
    `http_req_failed rate: ${metrics.http_req_failed ? (metrics.http_req_failed.values.rate * 100).toFixed(3) + '%' : 'n/a'}`,
    `checks rate: ${metrics.checks ? (metrics.checks.values.rate * 100).toFixed(3) + '%' : 'n/a'}`,
    `requests: ${metrics.http_reqs ? metrics.http_reqs.values.count : 'n/a'}`,
    '',
    ...thresholds,
    '',
  ].join('\n')
  return {
    [`/out/${date}/summary.json`]: JSON.stringify(data, null, 2),
    [`/out/${date}/summary.txt`]: text,
    stdout: text,
  }
}
