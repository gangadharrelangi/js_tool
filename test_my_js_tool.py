from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from my_js_tool import scan, scan_folder, findings
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess
import sys
import json


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            '/': ('text/html', '''<base href="/assets/"><script>fetch('/api/inline')</script>
                  <script src="app.js?v=1"></script><script src="app.js?v=1"></script>
                  <script src="http://localhost:1/external.js"></script>'''),
            '/assets/app.js?v=1': ('application/javascript', '''import './child.js';
                const api="/api/users"; const key="AIza''' + 'A' * 35 + '''";'''),
            '/assets/child.js': ('application/javascript', '''import './app.js?v=1'; fetch('/api/child');'''),
            '/broken': ('text/html', '<script src="/missing.js"></script>'),
            '/large.js': ('application/javascript', 'x' * 1000),
            '/redirect': ('redirect', '/assets/app.js?v=1'),
            '/external': ('redirect', 'http://localhost:1/no.js'),
        }
        item = routes.get(self.path)
        if item is None:
            self.send_error(404)
            return
        mime, body = item
        if mime == 'redirect':
            self.send_response(302)
            self.send_header('Location', body)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header('Content-Type', mime)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_html_inline_base_imports_duplicates_and_secrets(self):
        result = scan(self.base + '/')
        self.assertFalse(result['errors'])
        self.assertEqual(len(result['results']), 3)
        self.assertEqual(result['requests_attempted'], 3)
        self.assertEqual(len(result['skipped']), 1)
        endpoints = [v['value'] for r in result['results'] for v in r['endpoints']]
        self.assertIn('/api/inline', endpoints)
        self.assertIn('/api/users', endpoints)
        self.assertIn('/api/child', endpoints)
        secrets = [s for r in result['results'] for s in r['potential_secrets']]
        self.assertTrue(any(s['type'] == 'google_api' for s in secrets))

    def test_direct_js(self):
        self.assertEqual(len(scan(self.base + '/assets/child.js')['results']), 2)

    def test_errors_and_limits(self):
        self.assertEqual(len(scan(self.base + '/broken')['errors']), 1)
        self.assertTrue(scan(self.base + '/', max_files=1)['truncated'])
        self.assertEqual(len(scan(self.base + '/large.js', max_bytes=20)['errors']), 1)

    def test_redirect_policy(self):
        self.assertFalse(scan(self.base + '/redirect')['errors'])
        self.assertIn('external origin blocked', scan(self.base + '/external')['errors'][0]['error'])

    def test_invalid_scheme(self):
        with self.assertRaises(ValueError):
            scan('file:///etc/passwd')


class FolderTests(unittest.TestCase):
    def test_recursive_formats_parity_and_no_network(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'nested').mkdir()
            content = "fetch('/api/users'); const key='AIza" + 'A' * 35 + "';"
            for relative in ('app.js', 'nested/module.mjs', 'nested/common.CJS'):
                (root / relative).write_text(content)
            (root / 'ignore.txt').write_text(content)
            (root / 'link.js').symlink_to(root / 'app.js')
            (root / 'nested' / 'loop').symlink_to(root, target_is_directory=True)
            with patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('network used')):
                result = scan_folder(folder)
            self.assertFalse(result['errors'])
            self.assertEqual(len(result['results']), 3)
            self.assertEqual(result['requests_attempted'], 0)
            self.assertEqual(len(result['skipped']), 1)
            for item in result['results']:
                self.assertEqual(item, findings(item['source'], content))
            self.assertTrue(result['results'][0]['potential_secrets'])

    def test_limits_empty_missing_and_read_errors(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertIn('No .js', scan_folder(folder)['errors'][0]['error'])
            with self.assertRaises(ValueError):
                scan_folder(root / 'missing')
            (root / 'a.js').write_text('x' * 30)
            (root / 'b.js').write_text("fetch('/api/ok')")
            self.assertTrue(scan_folder(folder, max_files=1)['truncated'])
            self.assertFalse(scan_folder(folder, max_files=2)['truncated'])
            report = scan_folder(folder, max_bytes=20)
            self.assertEqual(len(report['errors']), 1)
            self.assertEqual(len(report['results']), 1)
            with patch.object(Path, 'open', side_effect=PermissionError('denied')):
                self.assertEqual(len(scan_folder(folder)['errors']), 2)

    def test_cli_positional_and_input_json(self):
        with TemporaryDirectory(prefix='js folder ') as folder:
            (Path(folder) / 'app.js').write_text("fetch('/api/ok')")
            script = str(Path(__file__).with_name('my_js_tool.py'))
            for args in ([folder], ['-i', folder]):
                run = subprocess.run([sys.executable, '-B', script, *args, '--json'],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(json.loads(run.stdout)['results'][0]['endpoints'][0]['value'], '/api/ok')
            run = subprocess.run([sys.executable, '-B', script, folder], capture_output=True, text=True)
            self.assertIn('endpoint L1: /api/ok', run.stdout)
            run = subprocess.run([sys.executable, '-B', script, folder + '/missing'], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)


if __name__ == '__main__':
    unittest.main()
