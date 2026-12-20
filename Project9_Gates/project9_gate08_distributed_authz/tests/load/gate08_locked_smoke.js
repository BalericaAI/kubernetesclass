// Optional controlled smoke: ONLY an instructor-approved local port-forward
// to the locked PEP. No credentials, no mutations, no external target.
import http from 'k6/http';
import { check, sleep } from 'k6';
export const options = {
  vus: 1, iterations: 10,
  thresholds: { checks: ['rate==1'] },
};
const base = 'http://127.0.0.1:18080';
export default function () {
  const ready = http.get(base + '/readyz', { timeout: '3s', redirects: 0 });
  check(ready, {
    'ready and remains locked': r => r.status === 200 && r.json('accepting_operations') === false,
  });
  const denied = http.get(base + '/falcon/read', {
    timeout: '3s', redirects: 0,
    headers: { 'X-Consumer-Username': 'chewbacca', 'X-Consumer-ID': '12345678-1234-4234-8234-123456789abc' },
  });
  check(denied, { 'spoofed identity rejected': r => r.status === 503 });
  sleep(0.2);
}
