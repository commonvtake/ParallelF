// k6 load test: mixed authenticated reads through the gateway.
//
//   make load-test            (k6 in Docker; RATE and DURATION optional)
//
// Acceptance (roadmap M16 #4): 50 requests/s for the whole run with
// p95 < 300 ms and under 1% failures. Every request carries the owner's
// token, so each one is authenticated by the gateway and re-authorised by
// the service, and most reach PostgreSQL.
import http from "k6/http";
import { check } from "k6";

const BASE = __ENV.PF_GATEWAY_URL || "http://localhost:8000";
const RATE = Number(__ENV.RATE || 50);
const DURATION = __ENV.DURATION || "60s";
const params = { headers: { Authorization: `Bearer ${__ENV.PF_TOKEN}` }, timeout: "10s" };

// Weighted like the dashboard's own traffic: overviews and lists.
const READS = [
  "/api/v1/core/me",
  "/api/v1/core/projects",
  "/api/v1/cloud/workloads",
  "/api/v1/cloud/nodes",
  "/api/v1/vpn/devices",
  "/api/v1/network/overview",
  "/api/v1/network/alerts",
  "/api/v1/network/incidents",
  "/api/v1/lab/targets",
  "/api/v1/lab/environments",
  "/api/v1/ai/investigations",
  "/api/v1/system/status",
];

export const options = {
  scenarios: {
    reads: {
      executor: "constant-arrival-rate",
      rate: RATE,
      timeUnit: "1s",
      duration: DURATION,
      preAllocatedVUs: 20,
      maxVUs: 100,
    },
  },
  thresholds: {
    http_req_duration: ["p(95)<300"],
    http_req_failed: ["rate<0.01"],
    dropped_iterations: ["count<10"],
  },
  summaryTrendStats: ["avg", "med", "p(90)", "p(95)", "p(99)", "max"],
};

export default function () {
  const path = READS[Math.floor(Math.random() * READS.length)];
  const res = http.get(`${BASE}${path}`, Object.assign({ tags: { route: path } }, params));
  check(res, { "status is 200": (r) => r.status === 200 });
}
