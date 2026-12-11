"""Exercise canonical scenarios against independent, deliberately small consumers.

These are scenario oracle controls, not full conformant cache implementations.
Usage: python3 tests/portable_controls.py /path/to/radis-check
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import http.client
import json
import socket
import subprocess
import sys
import threading
import re
import time
from piggyback_controls import run_controls


def probe(scenario, mode, expected, strict=False):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        origin_port = listener.getsockname()[1]
    cache, epoch, seen = {}, [0], []
    stored_at, invalidated = {}, set()
    timed = mode in ('no-stale-extensions', 'soft-purge-swr', 'sie-as-swr')
    lock = threading.Lock()

    def fetch(path, host):
        conn = http.client.HTTPConnection('127.0.0.1', origin_port, timeout=10)
        try:
            conn.request('GET', path, headers={'Host': host})
            response = conn.getresponse()
            result = response.status, response.getheaders(), response.read()
            with lock:
                seen.append((path, result[0]))
            return result
        finally:
            conn.close()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            with lock:
                epoch[0] += 1
                for path in list(cache):
                    policy = ', '.join(v for k, v in cache[path][1] if k.lower() == 'cache-control')
                    if mode == 'soft-purge-swr' and 'stale-while-revalidate=' in policy:
                        invalidated.add(path)
                    else:
                        del cache[path]
            self.send_response(204)
            self.end_headers()

        def do_GET(self):
            try:
                with lock:
                    cached = cache.get(self.path)
                    before = epoch[0]
                ready = '/bhv-' not in self.path
                hit = cached is not None and mode not in ('always-forward', 'no-stale', 'sie')
                background = False
                if timed and cached:
                    policy = ', '.join(v for k, v in cached[1] if k.lower() == 'cache-control')
                    age = time.monotonic() - stored_at[self.path]
                    ttl = re.search(r'(?:^|[, ])max-age=(\d+)', policy)
                    fresh = ttl is not None and age < int(ttl.group(1)) and self.path not in invalidated
                    background = ((mode == 'soft-purge-swr' and self.path in invalidated)
                                  or (mode == 'sie-as-swr' and not fresh and 'stale-if-error=' in policy))
                    hit = fresh or background
                if background:
                    path, host = self.path, self.headers.get('Host', 'example.test')
                    def refresh():
                        replacement = fetch(path, host)
                        with lock:
                            cache[path] = replacement
                            stored_at[path] = time.monotonic()
                            invalidated.discard(path)
                    threading.Thread(target=refresh, daemon=True).start()
                if hit:
                    result = cached
                else:
                    result = fetch(self.path, self.headers.get('Host', 'example.test'))
                    with lock:
                        changed = before != epoch[0]
                    if changed and mode == 'abort':
                        result = 503, [], b'original request aborted'
                    elif changed and mode == 'disconnect':
                        self.close_connection = True
                        return
                    elif changed and mode == 'retry-twice':
                        fetch(self.path, self.headers.get('Host', 'example.test'))
                        result = fetch(self.path, self.headers.get('Host', 'example.test'))
                    if mode == 'sie' and result[0] == 503 and cached:
                        result = cached
                    headers = ', '.join(v for k, v in result[1] if k.lower() == 'cdn-cache-control')
                    legacy = ', '.join(v for k, v in result[1] if k.lower() == 'cache-control')
                    policy = legacy if not headers or '@' in headers or '%' in headers or (mode == 'bad-fallback' and 'max-age="300"' in headers) else headers
                    # Absent usable max-age is heuristically cacheable here. Explicit
                    # no-cache still requires validation; combined no-store=?0 is false.
                    storable = 'no-cache' not in policy and ('no-store' not in policy or policy.endswith('no-store=?0'))
                    if mode not in ('always-forward', 'no-stale') and result[0] == 200 and not ready and storable:
                        if not changed or mode in ('unfenced', 'retry-twice'):
                            with lock:
                                cache[self.path] = result
                                stored_at[self.path] = time.monotonic()
                                invalidated.discard(self.path)
                status, headers, body = result
            except OSError:
                status, headers, body, hit = 503, [], b'origin unavailable', False
            self.send_response(status)
            for key, value in headers:
                if key.lower() not in ('content-length', 'transfer-encoding', 'connection', 'cache-status'):
                    self.send_header(key, value)
            self.send_header('Cache-Status', 'control; hit' if hit else 'control; fwd=miss')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        args = [str(Path(sys.argv[1]).resolve()), 'consumer', f'http://127.0.0.1:{server.server_port}',
                '--origin-listen', f'127.0.0.1:{origin_port}', '--filter', scenario,
                '--invalidate-token', 'local-fixture', '--json', '--ready-timeout-secs', '10']
        if strict:
            args.append('--require-optional')
        result = subprocess.run(args, capture_output=True, text=True, timeout=40)
        report = json.loads(result.stdout)
        observed = report['scenarios'][0]['outcome']
        print(json.dumps({'scenario': scenario, 'mode': mode, 'strict': strict,
                          'outcome': observed, 'exit': result.returncode, 'origin': seen,
                          'failure': report['scenarios'][0].get('failure')}), flush=True)
        assert observed == expected, report
        expected_exit = 1 if expected == 'fail' and (scenario != 'bhv-10' or strict) else 0
        assert result.returncode == expected_exit, report
        assert report['summary']['exit_code'] == expected_exit, report
        if expected == 'fail':
            expected_failure = {
                ('bhv-12', 'unfenced'): (9, 'request GET', ('expected body', 'post-fence', 'pre-fence')),
                ('bhv-12', 'always-forward'): (10, 'request GET', ('exactly 0 request(s)', 'it served 1')),
                ('bhv-15', 'bad-fallback'): (9, 'request GET', ('expected body', 'wrong-type-2', 'wrong-type-1')),
                ('bhv-10', 'never-expire'): (6, 'await-origin-hits', ('saw 1 request(s)', 'expected at least 2')),
                ('bhv-10', 'no-stale'): (5, 'request GET', ('expected status 200, observed 503',)),
                ('bhv-02', 'sie-as-swr'): (5, 'request GET', ('expected body', 'resource-2', 'resource-1')),
                ('bhv-09', 'soft-purge-swr'): (6, 'request GET', ('expected a 5xx status, observed 200',)),
            }[(scenario, mode)]
            failure = report['scenarios'][0]['failure']
            index, label, fragments = expected_failure
            assert failure['step_index'] == index, failure
            assert failure['step'].startswith(label), failure
            assert all(fragment in failure['message'] for fragment in fragments), failure
        if scenario == 'bhv-10':
            assert report['optional_checks']['verdict'] == expected.upper(), report
    finally:
        server.shutdown()
        server.server_close()


for mode in ('complete', 'abort', 'disconnect', 'retry-twice'):
    probe('bhv-12', mode, 'pass')
for mode in ('unfenced', 'always-forward'):
    probe('bhv-12', mode, 'fail')
probe('bhv-15', 'heuristic', 'pass')
probe('bhv-15', 'bad-fallback', 'fail')
probe('bhv-10', 'never-expire', 'fail', strict=True)
probe('bhv-10', 'no-stale', 'fail')
probe('bhv-10', 'no-stale', 'fail', strict=True)
probe('bhv-10', 'sie', 'pass', strict=True)

# These consumers implement ordinary freshness and invalidation, but neither
# stale extension. Permission to serve stale must remain optional.
probe('bhv-02', 'no-stale-extensions', 'pass')
probe('bhv-09', 'no-stale-extensions', 'pass')
probe('bhv-02', 'sie-as-swr', 'fail')
probe('bhv-09', 'soft-purge-swr', 'fail')

# A successful safe response must not invalidate, while unsafe error responses
# must still do so. Include independent always-forward/no-invalidation controls.
run_controls(sys.argv[1])
