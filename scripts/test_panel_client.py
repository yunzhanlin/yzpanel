"""Observer expiry must not resubmit work or change server session policy."""
import json
import os
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from panel_client import PanelClient, PanelAPIError


class ObserverExpiryTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.logins = 0
        self.reject_reads = 1
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, code, data, cookie=None):
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                if cookie:
                    self.send_header('Set-Cookie', cookie)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                outer.calls.append(('POST', self.path))
                self.rfile.read(int(self.headers.get('Content-Length', 0)))
                if self.path == '/api/login':
                    outer.logins += 1
                    self.reply(200, {'csrf': 'fixture-csrf-' + str(outer.logins)},
                               'fixture_session=' + str(outer.logins) + '; Path=/')
                else:
                    self.reply(401, {'error': 'expired'})

            def do_GET(self):
                outer.calls.append(('GET', self.path))
                if self.headers.get('Cookie') != 'fixture_session=' + str(outer.logins):
                    self.reply(401, {'error': 'stale session cookie'})
                    return
                if outer.reject_reads:
                    outer.reject_reads -= 1
                    self.reply(401, {'error': 'expired'})
                else:
                    self.reply(200, {'id': 'original-job', 'state': 'running'})

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.directory = tempfile.TemporaryDirectory()
        access = pathlib.Path(self.directory.name, 'access.json')
        access.write_text(json.dumps({'username': 'fixture', 'password': 'fixture-only-secret'}))
        access.chmod(0o600)
        self.environment = patch.dict(os.environ, {
            'PANEL_BASE': 'http://127.0.0.1:' + str(self.server.server_port),
            'PANEL_ACCESS_FILE': str(access),
        })
        self.environment.start()

    def tearDown(self):
        self.environment.stop()
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()
        self.directory.cleanup()

    def test_expired_read_reauthenticates_once_and_keeps_original_job(self):
        client = PanelClient()
        self.assertEqual(client.api('/jobs/original-job')['id'], 'original-job')
        self.assertEqual(self.logins, 2)
        self.assertEqual(self.calls, [('POST', '/api/login'), ('GET', '/api/jobs/original-job'),
                                     ('POST', '/api/login'), ('GET', '/api/jobs/original-job')])
        client.close()
        self.assertEqual(self.logins, 2)

    def test_mutation_is_never_retried_and_expired_logout_is_idempotent(self):
        client = PanelClient()
        with self.assertRaises(PanelAPIError) as error:
            client.api('/runtimes/install', {'release_id': 'fixture'})
        self.assertEqual(error.exception.status, 401)
        client.close()
        self.assertEqual(self.logins, 1)
        self.assertEqual(self.calls.count(('POST', '/api/runtimes/install')), 1)

    def test_continued_unauthorized_read_does_not_loop_authentication(self):
        self.reject_reads = 5
        client = PanelClient()
        with self.assertRaises(PanelAPIError):
            client.api('/jobs/original-job')
        self.assertEqual(self.logins, 2)
        self.assertEqual(self.calls.count(('GET', '/api/jobs/original-job')), 2)


if __name__ == '__main__':
    unittest.main()
