"""Independent bhv-06 oracle controls; deliberately not a general HTTP cache.

The fixed fixture uses JSON-compatible string lists and explicit long TTLs.
These consumers import no RADIS parsing, cache or invalidation implementation.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import http.client
import json
import socket
import subprocess
import sys
import threading
from urllib.parse import urlsplit


def probe(binary, mode, expected, failure_index=None, message_fragment=None, minimal_status=False):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        origin_port = listener.getsockname()[1]
    cache, observed = {}, []
    lock = threading.Lock()

    def values(headers, name):
        return [v for k, v in headers if k.lower() == name]

    def groups(headers, name):
        # Independent parser for this fixture's deliberately narrow vocabulary.
        return set(json.loads('[' + ','.join(values(headers, name)) + ']'))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def exchange(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            key = (self.headers.get('Host', 'fixture.example'), self.path)
            with lock:
                cached = cache.get(key) if self.command == 'GET' else None
            hit = cached is not None and mode != 'always-forward'
            if hit:
                status, headers, result = cached
            else:
                conn = http.client.HTTPConnection('127.0.0.1', origin_port, timeout=10)
                try:
                    conn.request(self.command, self.path, body=body,
                                 headers={'Host': key[0]})
                    response = conn.getresponse()
                    status, headers, result = response.status, response.getheaders(), response.read()
                finally:
                    conn.close()
                unsafe = self.command not in ('GET', 'HEAD', 'OPTIONS', 'TRACE')
                policy = ','.join(values(headers, 'cache-control'))
                storing = self.command == 'GET' and status == 200 and 'no-store' not in policy
                invalidate = (unsafe or (mode == 'unsafe-or-success' and 200 <= status < 300)
                              or (mode == 'unsafe-or-stored' and storing))
                if mode == 'never-invalidate':
                    invalidate = False
                with lock:
                    observed.append({'method': self.command, 'path': urlsplit(self.path).path,
                                     'status': status})
                    if invalidate:
                        invalidated = groups(headers, 'cache-group-invalidation')
                        for stored_key, stored in list(cache.items()):
                            if stored_key[0] == key[0] and invalidated & groups(stored[1], 'cache-groups'):
                                del cache[stored_key]
                    if storing:
                        cache[key] = status, headers, result
            self.send_response(status)
            for name, value in headers:
                if name.lower() not in ('content-length', 'transfer-encoding', 'connection', 'cache-status'):
                    self.send_header(name, value)
            # Rich diagnostics are optional. Reuse is proved by body and origin
            # observations, not by requiring the consumer to declare a hit.
            self.send_header('Cache-Status', 'control' if minimal_status else
                             ('control; hit' if hit else 'control; fwd=miss'))
            self.send_header('Content-Length', str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        do_GET = exchange
        do_POST = exchange

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        command = [str(Path(binary).resolve()), 'consumer',
                   f'http://127.0.0.1:{server.server_port}', '--origin-listen',
                   f'127.0.0.1:{origin_port}', '--filter', 'bhv-06', '--json',
                   '--ready-timeout-secs', '10']
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        report = json.loads(result.stdout)
        assert len(report['scenarios']) == 1, report
        scenario = report['scenarios'][0]
        evidence = {'mode': mode, 'minimal_status': minimal_status, 'outcome': scenario['outcome'],
                    'exit': result.returncode, 'failure': scenario.get('failure'),
                    'origin_requests': observed}
        print(json.dumps(evidence), flush=True)
        assert scenario['outcome'] == expected, report
        assert result.returncode == (0 if expected == 'pass' else 1), report
        assert report['summary']['exit_code'] == result.returncode, report
        if expected == 'fail':
            failure = scenario['failure']
            assert failure['step_index'] == failure_index, failure
            path, before, after = {
                'unsafe-or-success': ('/bhv-06/r1', 'r1-1', 'r1-2'),
                'unsafe-or-stored': ('/bhv-06/r1', 'r1-1', 'r1-2'),
                'always-forward': ('/bhv-06/article', 'article-1', 'article-2'),
                'never-invalidate': ('/bhv-06/article', 'article-2', 'article-1'),
            }[mode]
            assert failure['step'] == f'request GET {path}', failure
            assert message_fragment in failure['message'], failure
            assert before in failure['message'] and after in failure['message'], failure
        if mode in ('unsafe-or-success', 'unsafe-or-stored') and expected == 'fail':
            # Require the intended successful safe request to have happened.
            assert {'method': 'GET', 'path': '/bhv-06/safe-200', 'status': 200} in observed
            assert sum(x['path'] == '/bhv-06/r1' for x in observed) == 2, observed
        if expected == 'pass':
            # Positive invalidation must still work on an unsafe failed response.
            assert {'method': 'POST', 'path': '/bhv-06/edit-article', 'status': 500} in observed
            assert sum(x['path'] == '/bhv-06/article' for x in observed) == 3, observed
        return evidence
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def run_controls(binary):
    probe(binary, 'correct', 'pass')
    probe(binary, 'correct', 'pass', minimal_status=True)
    # Reported step indices are one-based, unlike JSON array positions.
    probe(binary, 'unsafe-or-success', 'fail', 28, 'expected body')
    probe(binary, 'unsafe-or-success', 'fail', 28, 'expected body', minimal_status=True)
    probe(binary, 'unsafe-or-stored', 'fail', 28, 'expected body')
    probe(binary, 'unsafe-or-stored', 'fail', 28, 'expected body', minimal_status=True)
    probe(binary, 'always-forward', 'fail', 7, 'expected body')
    probe(binary, 'never-invalidate', 'fail', 11, 'expected body')


if __name__ == '__main__':
    run_controls(sys.argv[1])
