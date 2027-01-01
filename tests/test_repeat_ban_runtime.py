"""Opt-in real Nginx test, using only a disposable loopback configuration."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from update_service import IntegrationRepairService


@unittest.skipUnless(os.environ.get('GPT_FIREWALL_TEST_NGINX'), 'requires explicitly selected Lua-enabled Nginx')
class RepeatBanRuntimeTest(unittest.TestCase):
    def test_cc_escalation_is_durable_site_only_and_revocable(self):
        self._runtime_fixture()

    def test_sensitive_scan_bans_with_cc_disabled_and_remains_site_scoped(self):
        self._runtime_fixture(scan=True)

    def _runtime_fixture(self, scan=False):
        binary = os.environ['GPT_FIREWALL_TEST_NGINX']
        with tempfile.TemporaryDirectory(prefix='gpt-firewall-repeat-isolated-') as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            (root / 'logs').mkdir()
            runtime = root / 'runtime'
            runtime.mkdir(mode=0o755)
            from tests.test_panel_performance import load_backend
            panel = load_backend(None)
            panel._free_waf_main__path = str(runtime) + os.sep
            key = runtime / '.gpt-firewall-management.key'
            key.write_bytes(os.urandom(32).hex().encode('ascii'))
            key.chmod(0o600)
            state = runtime / '.repeat-bans'
            state.mkdir(mode=0o700)
            snapshot_file = state / 'repeat_bans.json'
            snapshot_file.write_text(json.dumps(dict(version=1, revision='0' * 32, bans=[])))
            lock_path = state / '.repeat-bans.lock'
            lock_path.touch(mode=0o600)
            history_file = runtime / 'drop_ip.log'
            history_file.touch(mode=0o600)
            worker = ''
            if os.geteuid() == 0:
                import pwd
                import grp
                account = pwd.getpwnam('nobody')
                worker = 'user %s %s;\n' % (account.pw_name, grp.getgrgid(account.pw_gid).gr_name)
                for item in (state, snapshot_file, lock_path, history_file):
                    os.chown(str(item), account.pw_uid, account.pw_gid)
            snapshot_file.chmod(0o600)
            (runtime / 'rule').mkdir()
            (runtime / 'html').mkdir()
            config = {'open': True, 'log': False,
                      'cc': {'open': True, 'cycle': 1, 'endtime': 1, 'limit': 1, 'status': 403},
                      'retry': 6, 'retry_cycle': 60, 'retry_time': 60,
                      'reqfile_path': str(runtime / 'html'),
                      'scan': {'open': False, 'status': 403}, 'drop_abroad': {'open': False, 'status': 403}}
            for key in ('get', 'post', 'cookie', 'user-agent', 'other'):
                config[key] = {'open': False, 'reqfile': 'fixture.html', 'status': 403}
            (runtime / 'html/fixture.html').write_text('fixture rejection')
            (runtime / 'config.json').write_text(json.dumps(config))
            site = {'open': True, 'cc': dict(config['cc']), 'retry': 6, 'retry_cycle': 60, 'retry_time': 60,
                    'disable_php_path': [], 'disable_path': [], 'disable_ext': [], 'disable_upload_ext': [],
                    'url_rule': [], 'url_tell': []}
            policy = dict(enabled=True, window_seconds=86400,
                          tiers=[dict(threshold=5, ban_seconds=604800), dict(threshold=10, ban_seconds=2592000)])
            sites = {'fixture.example': dict(site, repeat_ban_policy=policy), 'other.example': dict(site)}
            sites['other.example']['cc'] = dict(config['cc'], open=False)
            if scan:
                config['cc']['open'] = False
                config['user-agent']['open'] = True
                sites['fixture.example']['cc'] = dict(config['cc'])
                sites['fixture.example']['user-agent'] = True
                sites['fixture.example']['url_white'] = ['^/allowed/']
                sites['fixture.example']['scan_abuse_policy'] = dict(enabled=True, window_seconds=60,
                    hit_threshold=30, distinct_targets=6, min_families=2, ban_seconds=3600)
                (runtime / 'rule/user_agent.json').write_text(json.dumps([[1, 'fixture-scanner']]))
                (runtime / 'config.json').write_text(json.dumps(config))
            (runtime / 'site.json').write_text(json.dumps(sites))
            (runtime / 'rule/scan_black.json').write_text(json.dumps({'cookie': [], 'header': [], 'args': []}))
            (runtime / 'rule/cn.json').write_text('[]')
            (runtime / 'rule/ip_white.json').write_text('[]')
            static = root / 'static'
            static.mkdir(mode=0o755)
            (static / 'fixture.txt').write_text('normal access completed')
            source = (Path(__file__).resolve().parents[1] / 'init.lua').read_text(encoding='utf-8')
            (root / 'init.lua').write_text(source.replace('local cpath = "/www/server/free_waf/"',
                                                        'local cpath = ' + json.dumps(str(runtime) + '/')))
            (root / 'access.lua').write_text('run_btwaf()\n')
            with socket.socket() as selected:
                selected.bind(('127.0.0.1', 0))
                port = selected.getsockname()[1]
            library = Path(binary).resolve().parents[1] / 'lib/lua'
            managed = IntegrationRepairService.INCLUDE.decode().replace(
                '/www/server/nginx/lib/lua/', library.as_posix() + '/').replace(
                '/www/server/free_waf/init.lua', str(root / 'init.lua')).replace(
                '/www/server/free_waf/waf.lua', str(root / 'access.lua')).replace(
                '/www/server/free_waf/.health-no-content', str(root / 'empty')).replace(
                '127.0.0.1:39091', '127.0.0.1:' + str(port))
            conf = root / 'nginx.conf'
            conf.write_text(worker + 'pid ' + str(root / 'nginx.pid') + ';\nerror_log ' + str(root / 'error.log') + ' notice;\n'
                'worker_processes 2; events { worker_connections 32; } http {\n'
                'keepalive_timeout 0; keepalive_requests 1;\n' + managed +
                'server { listen 127.0.0.1:' + str(port) + '; server_name fixture.example; access_log off;\n'
                'location / { root ' + str(static) + '; } }\n'
                'server { listen 127.0.0.1:' + str(port) + '; server_name other.example; access_log off;\n'
                'location / { root ' + str(static) + '; } } }\n')
            args = [binary, '-p', str(root) + '/', '-c', str(conf), '-g', 'daemon off;']
            diagnostic_stream = (root / 'startup.log').open('wb')
            self.addCleanup(diagnostic_stream.close)
            process = None

            def proof(path):
                wire = panel._free_waf_main__management_wire(path)
                return wire.split(b'X-GPT-Firewall-Auth: ')[1].split(b'\r\n')[0]

            health = 'gpt-firewall-health.invalid'

            def request(path='/fixture.txt', host='fixture.example', agent='fixture-browser', method='GET', auth=None):
                connection = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                try:
                    headers = {'Host': host, 'User-Agent': agent}
                    if host == health and not path.startswith('/_gpt_firewall_health/') and auth is not False:
                        headers['X-GPT-Firewall-Auth'] = auth or proof(path)
                    connection.request(method, path, headers=headers)
                    response = connection.getresponse()
                    return response.status, response.read(4096), dict(response.getheaders())
                finally:
                    connection.close()

            def start():
                nonlocal process
                process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=diagnostic_stream)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and process.poll() is None:
                    try:
                        if request('/_gpt_firewall_health/' + 'a' * 32, 'gpt-firewall-health.invalid')[0] == 200:
                            return
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.05)
                diagnostic = (root / 'startup.log').read_text(errors='replace')
                if (root / 'error.log').exists():
                    diagnostic += (root / 'error.log').read_text(errors='replace')
                self.fail(diagnostic[-2000:])

            def stop():
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)

            try:
                start()
                self.assertEqual(request('/get_active_bans_runtime', health, auth=False)[0], 404)
                self.assertEqual(request('/get_btwaf_drop_ip', health, auth=b'invalid')[0], 404)
                self.assertEqual(request('/clean_btwaf_drop_ip', health)[0], 404)
                self.assertEqual(request('/get_btwaf_drop_ip', health)[0], 200)
                if scan:
                    paths = ['/a/.env', '/b/.env', '/c/.env', '/a/.git/config', '/b/.git/config', '/c/.git/config']
                    for n in range(60):
                        self.assertEqual(request('/allowed' + paths[n % 6], agent='fixture-scanner')[0], 404)
                    for n in range(100):
                        self.assertEqual(request('/v1/chat/completions', agent='fixture-scanner')[0], 403)
                    self.assertEqual(request()[0], 200, 'ordinary UA/API rejections must not ban the IP')
                    from concurrent.futures import ThreadPoolExecutor
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        statuses = list(pool.map(lambda n: request(paths[n % 6], agent='fixture-scanner')[0], range(29)))
                    self.assertEqual(statuses, [403] * 29)
                    self.assertEqual(request()[0], 200)
                    self.assertEqual(request(paths[-1], agent='fixture-scanner')[0], 403)
                    self.assertEqual(request()[0], 403, 'ban must execute without CC and with logs disabled')
                    self.assertEqual(request(host='other.example')[0], 200)
                    status, body, _ = request('/get_active_bans_runtime', 'gpt-firewall-health.invalid')
                    rows = json.loads(body)['rows']
                    active = [r for r in rows if r['ip'] == '127.0.0.1' and r['reason'] == 'scan_abuse']
                    self.assertEqual(len(active), 1)
                    row = active[0]
                    self.assertEqual(row['enforcement'], 'active')
                    expires = row['expires_at']
                    for _ in range(20):
                        self.assertEqual(request()[0], 403)
                    _, body, _ = request('/get_active_bans_runtime', 'gpt-firewall-health.invalid')
                    self.assertEqual(next(r['expires_at'] for r in json.loads(body)['rows'] if r['reason'] == 'scan_abuse'), expires)
                    target = '/remove_active_ban_runtime?id=' + row['runtime_id'] + '&revision=' + row['runtime_revision']
                    signed = proof(target)
                    self.assertEqual(request(target, health, method='POST', auth=False)[0], 404)
                    self.assertEqual(request(target + '0', health, method='POST', auth=signed)[0], 404)
                    self.assertEqual(request()[0], 403)
                    _, body, _ = request(target, health, method='POST', auth=signed)
                    self.assertTrue(json.loads(body)['status'])
                    self.assertEqual(request(target, health, method='POST', auth=signed)[0], 404)
                    self.assertEqual(request()[0], 200)
                    history = [json.loads(line) for line in (runtime / 'drop_ip.log').read_text().splitlines()]
                    self.assertEqual(sum(r[-1] == 'scan_abuse' for r in history), 1)
                    return
                for count in range(5):
                    if count:
                        time.sleep(1.15)
                    self.assertEqual(request()[0], 200)
                    self.assertEqual(request()[0], 403)
                snapshot = json.loads(snapshot_file.read_text())
                self.assertEqual(len(snapshot['bans']), 1, 'five independent bans must persist with read-only program files')
                self.assertFalse((runtime / '.repeat-bans.lock').exists())
                self.assertFalse((runtime / 'repeat_bans.json').exists())
                self.assertEqual(runtime.stat().st_mode & 0o777, 0o755)
                self.assertEqual(snapshot_file.stat().st_mode & 0o777, 0o600)
                record = snapshot['bans'][0]
                self.assertEqual(record['site'], 'fixture.example')
                self.assertEqual(record['trigger_count'], 5)
                self.assertEqual(record['duration'], 604800)
                time.sleep(1.15)  # The unchanged, legacy global one-second CC ban has expired.
                self.assertEqual(request(host='other.example')[0], 200)
                for _ in range(20):
                    status, body, _ = request()
                    self.assertEqual(status, 403)
                    self.assertIn(b'fixture rejection', body)
                self.assertEqual(json.loads(snapshot_file.read_text()), snapshot)
                import fcntl
                self.assertTrue(lock_path.is_file(), 'runtime must use a fixed file lock')
                self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)
                with lock_path.open('rb') as held:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    before = time.monotonic()
                    status, body, _ = request('/remove_repeat_ban?site=fixture.example&ip=127.0.0.1', health, method='POST')
                    self.assertLess(time.monotonic() - before, 1, 'lock contention must not block a worker')
                    self.assertEqual(status, 200)
                    self.assertFalse(json.loads(body)['status'])
                    self.assertEqual(json.loads(snapshot_file.read_text()), snapshot)
                stop()
                start()
                self.assertEqual(request()[0], 403)
                self.assertEqual(request(host='other.example')[0], 200)
                status, body, _ = request('/remove_repeat_ban?site=fixture.example&ip=127.0.0.1', health, method='POST')
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(body)['status'])
                self.assertEqual(json.loads(snapshot_file.read_text())['bans'], [])
                self.assertEqual(request()[0], 200)
            finally:
                stop()


if __name__ == '__main__':
    unittest.main()
