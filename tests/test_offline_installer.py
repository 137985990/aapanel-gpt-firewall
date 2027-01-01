import ast
import ipaddress
import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PLUGIN_SOURCE = Path(__file__).resolve().parents[1]
# Synthetic data with the legacy runtime's actual JSON container shapes.
RULE_FIXTURES = {
    "cn": [[[192, 0, 2, 0], [192, 0, 2, 255]]],
    "scan_black": {"cookie": "fixture-cookie", "args": "fixture-args", "header": "fixture-header"},
    "ip_black": [[[198, 51, 100, 1], [198, 51, 100, 1], 4102444800]],
    "ip_white": [[[203, 0, 113, 1], [203, 0, 113, 1]]],
    "url_white": ["^/fixture-public$"],
    "url_black": [],
    "user_agent_white": [],
    "user_agent": [[1, "fixture-agent", "fixture rule", 0]],
    "header": [],
    "post": [[1, "fixture-post", "fixture rule", 0]],
    "cookie": [],
    "args": [[1, "fixture-args", "fixture rule", 0]],
    "url": [[1, "fixture-url", "fixture rule", 0]],
    "head_white": [],
}
NEW_LUA = (
    'local cpath = "/www/server/free_waf/"\n'
    "local state = cpath .. '.repeat-bans/repeat_bans.json'\n"
    "local lock = cpath .. '.repeat-bans/.repeat-bans.lock'\n"
    'function run_btwaf() end\n-- packaged runtime\n'
)
OLD_LUA = ('local cpath = "/www/server/free_waf/"\n'
           'function run_btwaf() end\n-- existing runtime\n')
WAF_INCLUDE = '''lua_package_path "/www/server/free_waf/?.lua;;";
lua_shared_dict free_waf 20m;
lua_shared_dict free_waf_drop_ip 10m;
lua_shared_dict free_waf_drop_sum 10m;
init_by_lua_file /www/server/free_waf/init.lua;
access_by_lua_file /www/server/free_waf/waf.lua;
log_by_lua_block { if ban_404_accumulate then ban_404_accumulate() end }
'''
DOMESTIC_LUA_SHA256 = 'ad3c6b78342859fd9f5fa93a50d4cda2176a16ae832580ffe9c3819a47d4e873'
REPEAT_JSON = '.repeat-bans/repeat_bans.json'
REPEAT_LOCK = '.repeat-bans/.repeat-bans.lock'


def repeat_snapshot(revision='a'):
    # Include an expired row: installation must not filter or reserialize history.
    row = dict(site='fixture.invalid', ip='192.0.2.18', started_at=1000, expires_at=1060,
               duration=60, trigger_count=3, window_seconds=180, threshold=2, reason='cc', path='/fixture')
    return (json.dumps(dict(bans=[row], revision=revision * 32, version=1), indent=2) + '\r\n').encode()


def manual_snapshot(**changes):
    row = dict(site='fixture.invalid', ip='192.0.2.18', started_at=1000,
               expires_at=1060, duration=60, reason='risk_advice', evidence_hash='e' * 64)
    row.update(changes)
    return (json.dumps(dict(version=1, revision='a' * 32, entries=[row]), indent=2) + '\r\n').encode()


class PublishedSourceFingerprintTest(unittest.TestCase):
    def test_migration_and_panel_agree_on_repeat_snapshot_schema(self):
        from ban_store import BanEscalationStore
        source = (PLUGIN_SOURCE / 'install.sh').read_text(encoding='utf-8')
        helper = ast.parse(source.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0])
        validator = next(fn for fn in helper.body if getattr(fn, 'name', '') == 'check_repeat_bytes')
        module = ast.parse('')
        module.body = [validator]
        def stop(message):
            raise ValueError(message)
        context = dict(json=json, re=re, ipaddress=ipaddress, repeat_stop=stop)
        exec(compile(module, '<installer-validator>', 'exec'), context)
        base = json.loads(repeat_snapshot())
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'snapshot'
            for edit, valid in (({}, True), ({'reason': 'scan_abuse'}, True),
                                ({'reason': 'login_failure'}, True), ({'reason': 'unknown'}, False),
                                ({'ip': '2001:db8::1'}, True), ({'site': 'a..b'}, False),
                                ({'duration': 60.0}, False), ({'ip': '2001:0db8::1'}, False),
                                ({'trigger_count': 1}, False), ({'path': '/bad?query'}, False)):
                with self.subTest(edit=edit):
                    body = json.dumps(dict(base, bans=[dict(base['bans'][0], **edit)])).encode()
                    path.write_bytes(body)
                    path.chmod(0o600)
                    if valid:
                        context['check_repeat_bytes'](body)
                        self.assertEqual(BanEscalationStore(path).read_snapshot(), json.loads(body))
                    else:
                        with self.assertRaises(ValueError):
                            context['check_repeat_bytes'](body)
                        with self.assertRaises(ValueError):
                            BanEscalationStore(path).read_snapshot()

    def test_published_v019_runtime_is_an_explicitly_verified_source(self):
        source = (PLUGIN_SOURCE / 'install.sh').read_text(encoding='utf-8')
        helper = source.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
        module = ast.parse(helper)
        assignment = next(node for node in module.body if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == 'KNOWN_COMMUNITY_LUA_SHA256'
                                  for target in node.targets))
        fingerprints = ast.literal_eval(assignment.value.args[0])
        # Exact init.lua digest from the retained, independently checked v0.1.9 release ZIP.
        self.assertIn('53accfb89fa4f8dbec1a7a17e0ea3bc6d8eb62bf89f188913aff788686829d9c', fingerprints)
        self.assertIn('b35499a6338bd4ee277152e087f987f4784370dd50d91a28e19da3266a251c0a', fingerprints)
        # Exact init.lua digest from the retained, checksum-verified v0.1.10 published ZIP.
        self.assertIn('fa409a492eb91ae7a214dca95e39fe8ee06e9e30a290bf057fce95d7b44df806', fingerprints)
        # Exact init.lua digest verified against the v0.1.11 published ZIP and source.
        self.assertIn('acecd6c0bca489dd98fb70efd4b8eeedb8752880cd522fb120f0a96c73460909', fingerprints)
        for version, digest in (
                ('0.1.12', '358d3b943d9a1e434ae3cd853ec01f47f5f7f996605b19be15be9ce67fb4b463'),
                ('0.1.13', '16305a27aae3f912e2c31a4828c3a3fb075ccc9115aea51232e62774f647dada'),
                ('0.1.14', 'bf0c2913ada5bfbd791e8e8921c6955ba7d43378ea851d2e953e66522e779271'),
                ('0.1.15', '18b2fa4fb466c55ad28d36cef0f23fe1619affea69845c58bdfaccfe6c349920'),
                ('0.1.16', 'fd7e9738c0f5067bbe8c4ecf95cb0689bbb2f3c7bbfd9bd65aa6d446b8242ab6'),
                ('0.1.18', 'c889f2bf8d2339190196af0d31e8083e269a4420b3f2af349bdc9d8b82c039b5'),
                ('0.1.19', 'd2b5871637ec6b9dd079968a68e0498e7b340b7956f50bdb5927fa5067c49830'),
                ('0.1.20', '68649af2045bfff6f504bb7e5141d45f5baaf4014e8db54bb0b81a15dd507682')):
            with self.subTest(version=version):
                self.assertIn(digest, fingerprints)
        # Exact init.lua digest from the deployed v0.1.17 package.
        self.assertIn('0e76a60a773ff274e04915528581e1674ac3f15c1c73fe75001bb415bc3a0e4d',
                      fingerprints)

    def manual_helpers(self):
        source = (PLUGIN_SOURCE / 'install.sh').read_text(encoding='utf-8')
        helper = ast.parse(source.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0])
        selected = [
            node for node in helper.body
            if (isinstance(node, (ast.ClassDef, ast.FunctionDef))
                and getattr(node, 'name', '') in {
                    'CheckError', 'sync_directory', 'save_journal', 'backup_manual_site_bans',
                    'check_manual_bytes', 'read_manual_site_bans'
                })
        ]
        module = ast.parse('')
        module.body = selected
        context = dict(
            os=os, stat=stat, hashlib=hashlib, tempfile=tempfile, json=json, Path=Path,
            ipaddress=ipaddress, re=re,
            resources={'manual_site_bans.json', 'manual_site_bans.json.lock', 'runtime_directory'},
        )
        exec(compile(module, '<installer-helper>', 'exec'), context)
        return context

    def test_manual_backup_agrees_with_panel_without_rewriting_records(self):
        from ban_store import ScopedBanStore
        context = self.manual_helpers()
        valid = manual_snapshot()
        record = json.loads(valid)['entries'][0]
        two_sites = json.loads(valid)
        two_sites['entries'].append(dict(record, site='other.invalid'))
        duplicate = json.loads(valid)
        duplicate['entries'].append(record)
        invalid = (
            b'', b'\xff', b'{' * 2000, b'{}', json.dumps(duplicate).encode(),
            valid.replace(b'"entries":', b'"entri\\u0065s": [], "entries":'),
            valid.replace(b'"site":', b'"site":"other.invalid", "site":'),
            valid.replace(b'"version": 1', b'"version": true'),
            valid.replace(b'a' * 32, b'x' * 32),
            manual_snapshot(site='a..b'), manual_snapshot(ip='::ffff:c000:212'),
            manual_snapshot(ip='2001:0db8::1'), manual_snapshot(reason='cc'),
            manual_snapshot(duration=60.0), manual_snapshot(expires_at=1061),
            manual_snapshot(duration=59, expires_at=1059), manual_snapshot(evidence_hash='bad'),
            manual_snapshot(duration=315360001, expires_at=315361001),
            manual_snapshot(extra=True), manual_snapshot(started_at=True, expires_at=61),
            manual_snapshot(started_at=9007199254740932, expires_at=9007199254740992),
            manual_snapshot(ip='fe80::1%eth0'), manual_snapshot(site=None),
            valid.replace(b'"entries": [', b'"entries": {}, "extra": ['),
        )
        accepted = (valid, json.dumps(two_sites).encode(),
                    manual_snapshot(ip='2001:db8::1', duration=315360000, expires_at=315361000))
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / 'runtime'
            runtime.mkdir()
            source = runtime / 'manual_site_bans.json'
            for i, body in enumerate(accepted + invalid):
                with self.subTest(index=i):
                    backup = runtime / ('.gpt-firewall-backup.' + str(i))
                    backup.mkdir()
                    source.write_bytes(body)
                    source.chmod(0o600)
                    if i < len(accepted):
                        self.assertEqual(ScopedBanStore(source).snapshot(), json.loads(body))
                        context['backup_manual_site_bans'](runtime, backup)
                        self.assertEqual((backup / source.name).read_bytes(), body)
                    else:
                        with self.assertRaises(ValueError):
                            ScopedBanStore(source).snapshot()
                        with self.assertRaises(context['CheckError']) as raised:
                            context['backup_manual_site_bans'](runtime, backup)
                        self.assertEqual(raised.exception.resource, source.name)
                        self.assertFalse((backup / 'manual_site_bans.manifest.json').exists())
                    self.assertEqual(source.read_bytes(), body)

    def test_preflight_guard_rejects_appearing_disappearing_or_replaced_files(self):
        context = self.manual_helpers()
        read = context['read_manual_site_bans']
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            for name in ('manual_site_bans.json', 'manual_site_bans.json.lock'):
                target = runtime / name
                _, missing = read(runtime)
                target.write_bytes(manual_snapshot() if name.endswith('.json') else b'')
                with self.assertRaises(context['CheckError']) as created:
                    read(runtime, missing)
                self.assertEqual(created.exception.resource, name)
                _, original = read(runtime)
                replacement = runtime / 'replacement'
                replacement.write_bytes(target.read_bytes())
                os.replace(str(replacement), str(target))
                with self.assertRaises(context['CheckError']) as replaced:
                    read(runtime, original)
                self.assertEqual(replaced.exception.code, 'migration_conflict')
                target.unlink()
                with self.assertRaises(context['CheckError']) as deleted:
                    read(runtime, original)
                self.assertEqual(deleted.exception.code, 'migration_conflict')

    def test_manual_site_ban_backup_rejects_replacement_between_read_and_identity_check(self):
        context = self.manual_helpers()
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / 'runtime'
            runtime.mkdir()
            backup = runtime / '.gpt-firewall-backup.race'
            backup.mkdir()
            target = runtime / 'manual_site_bans.json'
            replacement = runtime / 'replacement.json'
            original = b'{"version":1,"revision":"' + b'a' * 32 + b'","entries":[]}\n'
            target.write_bytes(original)
            replacement.write_bytes(b'operator replacement\n')
            original_lstat = Path.lstat
            calls = [0]

            def replace_on_identity_check(path):
                if path == target:
                    calls[0] += 1
                    if calls[0] == 2:
                        os.replace(str(replacement), str(target))
                return original_lstat(path)

            with mock.patch.object(Path, 'lstat', new=replace_on_identity_check):
                with self.assertRaises(context['CheckError']) as failure:
                    context['backup_manual_site_bans'](runtime, backup)
            self.assertEqual(failure.exception.code, 'migration_conflict')
            self.assertEqual(target.read_bytes(), b'operator replacement\n')
            self.assertFalse((backup / 'manual_site_bans.json').exists())


MOCK_NGINX = r'''#!/bin/bash
set -eu
root="${BASH_SOURCE[0]%/www/server/nginx/sbin/nginx}"
candidate=false
if grep -q 'packaged runtime' "$root/www/server/free_waf/init.lua"; then candidate=true; fi
printf '%s|candidate=%s\n' "$*" "$candidate" >> "$root/nginx-calls.log"
case "$1" in
    -T) cat "$root/nginx-dump.txt" ;;
    -t)
        if [ -e "$root/fail-baseline-test" ]; then exit 1; fi
        if $candidate && [ -e "$root/fail-candidate-test" ]; then exit 1; fi
        ;;
    -s)
        [ "$2" = reload ] || exit 90
        if $candidate && [ -e "$root/fail-candidate-reload" ]; then exit 1; fi
        if ! $candidate && [ -e "$root/fail-rollback-reload" ]; then exit 1; fi
        ;;
    *) exit 91 ;;
esac
'''


def find_bash():
    if os.name == "nt":
        git_bash = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
        if git_bash.is_file():
            return str(git_bash)
    return shutil.which("bash")


class OfflineInstallerTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue((PLUGIN_SOURCE / "install.sh").is_file(), "offline install.sh is missing")
        self.bash = find_bash()
        if not self.bash:
            self.skipTest("Bash is required to exercise the installer")
        self.temp = tempfile.TemporaryDirectory(prefix="gpt-firewall-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plugin = self.root / "www/server/panel/plugin/free_waf"
        self.runtime = self.root / "www/server/free_waf"
        self.nginx = self.root / "www/server/nginx/sbin/nginx"
        self.conf = self.root / "www/server/nginx/conf/nginx.conf"
        self.include = self.root / "www/server/panel/vhost/nginx/free_waf.conf"
        source = (PLUGIN_SOURCE / "install.sh").read_text(encoding="utf-8")
        community_marker = "KNOWN_COMMUNITY_LUA_SHA256 = frozenset({"
        self.assertEqual(source.count(community_marker), 1, "community runtime hash allowlist is missing or ambiguous")
        fixture_hashes = "".join(
            "\n    {!r},".format(hashlib.sha256(lua.encode("utf-8")).hexdigest())
            for lua in (OLD_LUA, NEW_LUA)
        )
        self.write(self.plugin / "install.sh", source.replace(community_marker, community_marker + fixture_hashes, 1))
        self.write(self.plugin / "init.lua", NEW_LUA)
        for name in ("free_waf_main.py", "report_store.py", "website_statistics.py", "update_service.py"):
            self.write(self.plugin / name, "# imported backend; prior version unavailable\n")
        shutil.copyfile(str(PLUGIN_SOURCE / 'ban_store.py'), str(self.plugin / 'ban_store.py'))
        self.write(self.plugin / "index.html", "<html>already imported UI</html>\n")
        self.write_json(self.plugin / "info.json", {"name": "free_waf", "versions": "0.1.21"})
        self.write_json(self.plugin / "rule.json", ["scanner_signature"])
        self.write(self.runtime / "init.lua", OLD_LUA)
        self.write(self.runtime / "waf.lua", "run_btwaf()\n")
        self.write_json(self.runtime / "site.json", {"example.invalid": {"open": True}})
        self.write_json(self.runtime / "total.json", {"total": 9, "sites": {}, "rules": {}})
        self.write(self.runtime / "drop_ip.log", "existing ban history\n")
        self.write_json(self.runtime / "rule/ip_black_meta.json", {"fixture": {"expires": 123}})
        for name, data in RULE_FIXTURES.items():
            self.write_json(self.runtime / "rule" / (name + ".json"), data)
        config = {
            "open": True, "retry": 6, "retry_time": 600, "retry_cycle": 60,
            "cc": {"open": True, "cycle": 60, "endtime": 600, "limit": 100, "status": 403},
            "logs_path": "/www/wwwlogs/free_waf_log",
            "reqfile_path": "/www/server/free_waf/html",
        }
        for key, template in (("get", "get"), ("post", "post"), ("cookie", "cookie"),
                              ("user-agent", "user_agent"), ("other", "other")):
            config[key] = {"status": 403, "reqfile": template + ".html"}
            if key != "other":
                config[key]["open"] = True
            self.write(self.runtime / "html" / (template + ".html"), "<p>existing template</p>\n")
        for key in ("scan", "drop_abroad", "url_black"):
            config[key] = {"open": True, "status": 403}
        self.write_json(self.runtime / "config.json", config)
        self.write(self.root / "www/wwwlogs/free_waf_log/history.log", "existing request history\n")
        self.write(self.conf, "http { include /www/server/panel/vhost/nginx/*.conf; }\n")
        self.write(self.include, WAF_INCLUDE)
        self.write(self.nginx, MOCK_NGINX)
        self.nginx.chmod(0o755)
        python = self.root / "www/server/panel/pyenv/bin/python"
        if os.name == "nt":
            self.write(python, "#!/bin/bash\nexec '" + Path(sys.executable).as_posix() + "' \"$@\"\n")
            python.chmod(0o755)
        else:
            python.parent.mkdir(parents=True)
            python.symlink_to(sys.executable)
        self.set_active(True)
        self.network_bin = self.root / "no-network-bin"
        for name in ("wget", "curl", "apt", "apt-get", "yum", "dnf", "pip", "pip3", "nginx"):
            tool = self.network_bin / name
            self.write(tool, '#!/bin/bash\nprintf "forbidden command\\n" >&2\nexit 99\n')
            tool.chmod(0o755)

    @staticmethod
    def write(path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('w', encoding='utf-8', newline='\n') as stream:
            stream.write(content)

    def write_json(self, path, data):
        self.write(path, json.dumps(data))

    def set_active(self, active):
        dump = "# configuration file /www/server/nginx/conf/nginx.conf:\n"
        dump += self.conf.read_text(encoding="utf-8")
        if active:
            dump += "# configuration file /www/server/panel/vhost/nginx/free_waf.conf:\n"
            dump += self.include.read_text(encoding="utf-8")
        self.write(self.root / "nginx-dump.txt", dump)

    def run_installer(self, operation="install", test_mode=True):
        environment = os.environ.copy()
        environment["PYTHONUTF8"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        environment["GPT_FIREWALL_TEST_ROOT"] = self.root.as_posix()
        environment["PATH"] = str(self.network_bin) + os.pathsep + environment["PATH"]
        args = [self.bash, str(self.plugin / "install.sh"), operation]
        if test_mode:
            args.append("--test-mode")
        return subprocess.run(args, env=environment, capture_output=True, encoding="utf-8", timeout=20)

    def status(self):
        return json.loads((self.plugin / "install-status.json").read_text(encoding="utf-8"))

    def calls(self):
        path = self.root / "nginx-calls.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def state_snapshot(self):
        paths = [p for p in self.runtime.rglob("*") if p.is_file() and p.name != "init.lua"]
        paths += [self.include, self.conf, self.root / "www/wwwlogs/free_waf_log/history.log"]
        return {str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_mtime_ns, stat.S_IMODE(p.stat().st_mode))
                for p in paths if p.is_file() and ".gpt-firewall-" not in str(p)
                and '.statistics' not in p.parts and p.name not in ('ip_black.json.lock', '.endpoint-policy.lock')
                and p not in (self.runtime / REPEAT_JSON, self.runtime / REPEAT_LOCK)}

    def assert_storage_prepared(self, before):
        # Only managed permissions change; contents and mtimes must still match.
        expected = dict(before)
        if os.name == 'posix':
            modes = {'rule/' + key + '.json': 0o640 for key in RULE_FIXTURES}
            modes.update({'rule/ip_black.json': 0o660, 'drop_ip.log': 0o660})
            for relative, mode in modes.items():
                name = str((self.runtime / relative).relative_to(self.root))
                expected[name] = (*before[name][:2], mode)
        self.assertEqual(self.state_snapshot(), expected)

    def assert_failed_without_runtime_change(self, result, before):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), OLD_LUA)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(any("-s reload" in call for call in self.calls()))
        self.assertFalse(list(self.runtime.glob(".gpt-firewall-backup.*")))

    def test_upgrades_only_runtime_code_and_keeps_imported_plugin_files(self):
        before = self.state_snapshot()
        backend = (self.plugin / "free_waf_main.py").read_bytes()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), NEW_LUA)
        self.assert_storage_prepared(before)
        self.assertEqual((self.plugin / "free_waf_main.py").read_bytes(), backend)
        status = self.status()
        self.assertEqual(status["status"], "success")
        self.assertEqual(status["version"], "0.1.21")
        self.assertEqual(status["plugin_name"], "free_waf")
        self.assertTrue(status["waf_active"])
        self.assertTrue(status["runtime_changed"])
        self.assertFalse(status["plugin_rollback_available"])
        self.assertFalse(status["lua_execution_verified"])
        backups = list(self.runtime.glob(".gpt-firewall-backup.*/init.lua"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), OLD_LUA)
        self.assertEqual(len([c for c in self.calls() if "-s reload" in c]), 1)
        self.assertGreaterEqual(len([c for c in self.calls() if c.startswith("-t ")]), 2)

    def test_manual_site_ban_snapshot_and_lock_are_backed_up_exactly(self):
        snapshot = b'{"version":1,"revision":"' + b'a' * 32 + b'","entries":[]}\n'
        lock = b'manual-lock-fixture\n'
        self.write(self.runtime / 'manual_site_bans.json', snapshot.decode())
        (self.runtime / 'manual_site_bans.json.lock').write_bytes(lock)
        identities = [
            (self.runtime / name).stat().st_ino
            for name in ('manual_site_bans.json', 'manual_site_bans.json.lock')
        ]
        before = self.state_snapshot()

        result = self.run_installer()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_storage_prepared(before)
        status = self.status()
        self.assertIsInstance(status.get('manual_site_ban_backup'), str)
        backup = self.runtime / status['manual_site_ban_backup']
        self.assertEqual((backup / 'manual_site_bans.json').read_bytes(), snapshot)
        self.assertEqual((backup / 'manual_site_bans.json.lock').read_bytes(), lock)
        manifest = json.loads((backup / 'manual_site_bans.manifest.json').read_text())
        self.assertEqual(manifest['version'], 1)
        self.assertEqual(manifest['files']['manual_site_bans.json']['bytes'], len(snapshot))
        self.assertEqual(manifest['files']['manual_site_bans.json.lock']['bytes'], len(lock))
        self.assertEqual(
            manifest['files']['manual_site_bans.json']['sha256'],
            hashlib.sha256(snapshot).hexdigest(),
        )
        self.assertEqual(
            manifest['files']['manual_site_bans.json.lock']['sha256'],
            hashlib.sha256(lock).hexdigest(),
        )
        self.assertEqual(
            identities,
            [
                (self.runtime / name).stat().st_ino
                for name in ('manual_site_bans.json', 'manual_site_bans.json.lock')
            ],
        )

    def test_missing_manual_site_ban_snapshot_is_not_created(self):
        result = self.run_installer()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.runtime / 'manual_site_bans.json').exists())
        self.assertFalse((self.runtime / 'manual_site_bans.json.lock').exists())
        backup = self.runtime / self.status()['manual_site_ban_backup']
        manifest = json.loads((backup / 'manual_site_bans.manifest.json').read_text())
        self.assertEqual(manifest['files'], {
            'manual_site_bans.json': {'existed': False},
            'manual_site_bans.json.lock': {'existed': False},
        })

    def test_policy_recovery_blocks_preflight_without_reading_or_replacing_state(self):
        pending = self.runtime / '.policy-recovery/pending.json'
        self.write(pending, 'private-unfinished-policy')
        before = self.state_snapshot()
        inode = pending.stat().st_ino
        result = self.run_installer()
        self.assert_failed_without_runtime_change(result, before)
        self.assertEqual(pending.stat().st_ino, inode)
        status = self.status()
        self.assertEqual(status['stage'], 'preflight')
        self.assertEqual(status.get('diagnostic_code'), 'policy_recovery')
        self.assertNotIn('private-unfinished-policy', result.stdout + result.stderr + json.dumps(status))
        self.assertFalse(self.calls())

    def test_policy_recovery_invalid_directory_is_not_absence(self):
        (self.runtime / '.policy-recovery').write_bytes(b'not a directory')
        before = self.state_snapshot()
        self.assert_failed_without_runtime_change(self.run_installer(), before)
        self.assertFalse(self.calls())

    def test_policy_recovery_during_candidate_test_blocks_both_reloads(self):
        recovery = self.runtime / '.policy-recovery'
        recovery.mkdir()
        self.write(self.nginx, MOCK_NGINX.replace('    -t)', '''    -t)
        if $candidate; then printf pending > "$root/www/server/free_waf/.policy-recovery/pending.json"; fi'''))
        result = self.run_installer()
        self.assertFalse(any('-s reload' in call for call in self.calls()), self.calls())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((recovery / 'pending.json').read_bytes(), b'pending')
        self.assertEqual((self.runtime / 'init.lua').read_text(), OLD_LUA)
        self.assertEqual(self.status()['diagnostic_code'], 'policy_recovery')
        self.assertNotEqual(self.status()['rollback'], 'restored')

    def test_policy_recovery_during_reload_cannot_be_reported_as_complete(self):
        recovery = self.runtime / '.policy-recovery'
        recovery.mkdir()
        (recovery / 'last.json').write_bytes(b'previous')
        self.write(self.nginx, MOCK_NGINX.replace('    -s)', '''    -s)
        printf pending > "$root/www/server/free_waf/.policy-recovery/pending.json"'''))
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status().get('diagnostic_code'), 'policy_recovery')
        self.assertEqual((recovery / 'pending.json').read_bytes(), b'pending')
        self.assertEqual((recovery / 'last.json').read_bytes(), b'previous')
        self.assertEqual(sum('-s reload' in call for call in self.calls()), 1)

    def test_corrupt_manual_bans_stop_at_preflight_without_disclosing_input(self):
        for data, code in ((b'{"secret-fixture":', 'invalid_json'),
                           (manual_snapshot(reason='secret-fixture'), 'json_schema')):
            with self.subTest(code=code):
                (self.runtime / 'manual_site_bans.json').write_bytes(data)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                status = self.status()
                self.assertEqual(status['stage'], 'preflight')
                self.assertEqual(status['diagnostic_code'], code)
                self.assertEqual(status['diagnostic_resource'], 'manual_site_bans.json')
                self.assertNotIn('secret-fixture', result.stdout + result.stderr + json.dumps(status))
                self.assertFalse(self.calls())

    def test_manual_snapshot_changed_between_preflight_and_backup_blocks_upgrade(self):
        target = self.runtime / 'manual_site_bans.json'
        target.write_bytes(manual_snapshot())
        replacement = manual_snapshot(site='another.invalid')
        self.assertEqual(len(target.read_bytes()), len(replacement))
        (self.root / 'replacement').write_bytes(replacement)
        self.write(self.nginx, MOCK_NGINX.replace('    -T) cat', '''    -T)
        cp "$root/replacement" "$root/www/server/free_waf/manual_site_bans.json"
        cat'''))
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status().get('diagnostic_code'), 'migration_conflict')
        self.assertEqual(target.read_bytes(), replacement)
        self.assertEqual((self.runtime / 'init.lua').read_text(), OLD_LUA)
        self.assertFalse(any('-s reload' in call for call in self.calls()))

    @unittest.skipUnless(os.name == 'posix', 'POSIX file mode is required')
    def test_manual_snapshot_unusable_by_lua_blocks_upgrade_without_chmod(self):
        target = self.runtime / 'manual_site_bans.json'
        target.write_bytes(manual_snapshot())
        target.chmod(0o666)
        before = self.state_snapshot()
        self.assert_failed_without_runtime_change(self.run_installer(), before)
        self.assertEqual(self.status()['diagnostic_code'], 'storage_permissions')

    def test_repeat_login_failure_record_survives_migration_byte_for_byte(self):
        self.set_active(False)
        body = repeat_snapshot().replace(b'"cc"', b'"login_failure"')
        (self.runtime / 'repeat_bans.json').write_bytes(body)
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.runtime / REPEAT_JSON).read_bytes(), body)
        self.assertEqual((Path(self.status()['runtime_backup']) / 'repeat_bans.json').read_bytes(), body)

    def test_oversized_manual_site_ban_snapshot_stops_before_runtime_replace(self):
        body = b'x' * (1024 * 1024 + 1)
        (self.runtime / 'manual_site_bans.json').write_bytes(body)
        result = self.run_installer()

        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()['status'], 'failed')
        self.assertEqual(self.status()['diagnostic_code'], 'storage_permissions')
        self.assertEqual(self.status()['diagnostic_resource'], 'manual_site_bans.json')
        self.assertEqual((self.runtime / 'manual_site_bans.json').read_bytes(), body)
        self.assertEqual((self.runtime / 'init.lua').read_text(), OLD_LUA)
        self.assertFalse(any('-s reload' in call for call in self.calls()))
        self.assertTrue(list(self.runtime.glob('.gpt-firewall-backup.*/manual_site_bans.manifest.json')) == [])

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink behavior is required')
    def test_manual_site_ban_symlinks_stop_before_runtime_replace(self):
        for name in ('manual_site_bans.json', 'manual_site_bans.json.lock'):
            with self.subTest(name=name):
                target = self.runtime / name
                victim = self.runtime / ('.' + name + '.victim')
                body = b'{"version":1,"revision":"' + b'b' * 32 + b'","entries":[]}\n'
                victim.write_bytes(body)
                target.symlink_to(victim.name)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                self.assertEqual(self.status()['diagnostic_code'], 'unsafe_resource')
                self.assertTrue(target.is_symlink())
                target.unlink()
                victim.unlink()

    @unittest.skipUnless(os.name == 'posix', 'POSIX hard-link behavior is required')
    def test_manual_site_ban_hardlinks_stop_before_runtime_replace(self):
        for name in ('manual_site_bans.json', 'manual_site_bans.json.lock'):
            with self.subTest(name=name):
                target = self.runtime / name
                peer = self.runtime / ('.' + name + '.peer')
                body = b'{"version":1,"revision":"' + b'c' * 32 + b'","entries":[]}\n'
                target.write_bytes(body)
                os.link(str(target), str(peer))
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                self.assertEqual(self.status()['diagnostic_code'], 'unsafe_resource')
                self.assertEqual(target.stat().st_ino, peer.stat().st_ino)
                target.unlink()
                peer.unlink()

    def test_repeat_empty_seed_ignores_logs_and_does_not_create_legacy_files(self):
        self.write(self.runtime / 'drop_ip.log', repeat_snapshot().decode())
        mode = self.runtime.stat().st_mode
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        target = self.runtime / REPEAT_JSON
        self.assertTrue(target.is_file(), 'the repeat snapshot was not published')
        self.assertEqual(json.loads(target.read_bytes()), dict(version=1, revision='0' * 32, bans=[]))
        self.assertEqual((self.runtime / REPEAT_LOCK).read_bytes(), b'')
        self.assertEqual(sorted(p.name for p in target.parent.iterdir()), ['.repeat-bans.lock', 'repeat_bans.json'])
        self.assertFalse((self.runtime / 'repeat_bans.json').exists())
        self.assertFalse((self.runtime / '.repeat-bans.lock').exists())
        self.assertEqual(self.runtime.stat().st_mode, mode)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o700)
            for path in (target, self.runtime / REPEAT_LOCK):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_repeat_migration_backs_up_exact_bytes_and_reinstall_uses_only_new_store(self):
        self.set_active(False)
        legacy, target = self.runtime / 'repeat_bans.json', self.runtime / REPEAT_JSON
        first, latest = repeat_snapshot(), repeat_snapshot('b')
        legacy.write_bytes(first)
        old_lock = self.runtime / '.repeat-bans.lock'
        old_lock.touch()
        legacy_ids = [p.stat().st_ino for p in (legacy, old_lock)]
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.is_file(), 'legacy bytes were not published')
        self.assertEqual(target.read_bytes(), first)
        self.assertEqual((Path(self.status()['runtime_backup']) / 'repeat_bans.json').read_bytes(), first)
        self.assertEqual(legacy.read_bytes(), first)
        self.assertEqual([p.stat().st_ino for p in (legacy, old_lock)], legacy_ids)
        target.write_bytes(latest)
        ids = [p.stat().st_ino for p in (target, self.runtime / REPEAT_LOCK)]
        legacy.write_bytes(b'invalid stale legacy; never consult on reinstall')
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.status()['runtime_changed'])
        self.assertEqual(target.read_bytes(), latest)
        self.assertEqual([p.stat().st_ino for p in (target, self.runtime / REPEAT_LOCK)], ids)
        backup = Path(self.status()['runtime_backup']) / 'repeat_bans.json'
        self.assertEqual(backup.read_bytes(), latest)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)

    def test_repeat_invalid_legacy_never_publishes_partial_directory(self):
        self.set_active(False)
        legacy = self.runtime / 'repeat_bans.json'
        valid = repeat_snapshot()
        row = json.loads(valid)['bans'][0]
        duplicate = json.loads(valid)
        duplicate['bans'].append(row)
        invalid = (b'', valid.replace(b'"duration": 60', b'"duration": 61'),
                   valid.replace(b'"version": 1', b'"version": 1, "version": 1'),
                   valid.replace(b'"threshold": 2', b'"threshold": true'), json.dumps(duplicate).encode(),
                   valid + b' ' * (1024 * 1024))
        for body in invalid:
            with self.subTest(length=len(body)):
                legacy.write_bytes(body)
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, 'invalid legacy snapshot passed')
                self.assertFalse((self.runtime / '.repeat-bans').exists())
                self.assertEqual(legacy.read_bytes(), body)
                self.assertEqual((self.runtime / 'init.lua').read_text(), OLD_LUA)
                self.assertEqual(self.status().get('diagnostic_resource'), 'repeat_bans.json')

    def test_repeat_installed_missing_or_corrupt_never_uses_legacy_again(self):
        self.set_active(False)
        target, lock = self.runtime / REPEAT_JSON, self.runtime / REPEAT_LOCK
        (self.runtime / 'repeat_bans.json').write_bytes(repeat_snapshot())
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.exists(), 'initial migration did not run')
        for problem in ('corrupt', 'missing_json', 'missing_lock', 'missing_directory'):
            with self.subTest(problem=problem):
                if problem == 'corrupt':
                    target.write_bytes(b'damaged')
                elif problem == 'missing_directory':
                    target.parent.rename(self.runtime / 'retained-by-operator')
                    # The durable installation marker must survive even a separate Lua rollback.
                    self.write(self.runtime / 'init.lua', OLD_LUA)
                else:
                    (target if problem == 'missing_json' else lock).unlink()
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, 'reinstallation silently reseeded ' + problem)
                if problem == 'corrupt':
                    self.assertEqual(target.read_bytes(), b'damaged')
                elif problem == 'missing_directory':
                    self.assertFalse(target.parent.exists())
                    continue
                else:
                    self.assertFalse((target if problem == 'missing_json' else lock).exists())
                target.write_bytes(repeat_snapshot('b'))
                target.chmod(0o600)
                lock.touch()
                lock.chmod(0o600)

    def test_repeat_active_legacy_writer_requires_maintenance_even_with_idle_or_absent_lock(self):
        legacy = self.runtime / 'repeat_bans.json'
        legacy.write_bytes(repeat_snapshot())
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, 'active legacy runtime cannot switch lock domains')
        self.assertIn('旧', result.stderr)
        self.assertFalse((self.runtime / '.repeat-bans').exists())
        legacy.unlink()
        self.write_json(self.runtime / 'site.json', {'fixture.invalid': {'repeat_ban_policy': {'enabled': True}}})
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, 'an enabled old writer may create the very first snapshot')
        self.assertFalse((self.runtime / '.repeat-bans').exists())
        self.assertFalse(any('-s reload' in call for call in self.calls()))

    def test_repeat_configured_but_stopped_nginx_can_migrate_without_disabling_include(self):
        self.write(self.root / 'proc/1/comm', 'init\n')
        self.write(self.root / 'proc/1/cmdline', 'init\0')
        (self.runtime / 'repeat_bans.json').write_bytes(repeat_snapshot())
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.runtime / REPEAT_JSON).read_bytes(), repeat_snapshot())
        self.assertFalse(any('-s reload' in call for call in self.calls()))
        self.assertIs(self.status()['lua_execution_verified'], False)

    def test_repeat_master_without_workers_is_not_verified_maintenance(self):
        self.write(self.root / 'proc/1/comm', 'init\n')
        self.write(self.root / 'proc/1/cmdline', 'init\0')
        self.write(self.root / 'proc/208/comm', 'nginx\n')
        self.write(self.root / 'proc/208/cmdline', 'nginx: master process\0')
        (self.runtime / 'repeat_bans.json').write_bytes(repeat_snapshot())
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.runtime / '.repeat-bans').exists())

    def test_recognised_previous_dedicated_reader_does_not_require_same_package_hash(self):
        self.set_active(False)
        self.assertEqual(self.run_installer().returncode, 0)
        stored = self.runtime / REPEAT_JSON
        stored.write_bytes(repeat_snapshot('b'))
        self.write(self.runtime / 'init.lua', NEW_LUA)
        self.write(self.plugin / 'init.lua', NEW_LUA.replace('packaged runtime', 'next packaged runtime'))
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stored.read_bytes(), repeat_snapshot('b'))

    def test_interrupted_cutover_resumes_only_an_identical_store_without_replacing_it(self):
        self.set_active(False)
        (self.runtime / 'repeat_bans.json').write_bytes(repeat_snapshot())
        self.write(self.root / 'fail-candidate-test', '1')
        self.assertNotEqual(self.run_installer().returncode, 0)
        target, lock = self.runtime / REPEAT_JSON, self.runtime / REPEAT_LOCK
        identities = [p.stat().st_ino for p in (target, lock)]
        (self.root / 'fail-candidate-test').unlink()
        # Directory is already published; simulate interruption before marking it.
        (self.runtime / '.gpt-firewall-repeat-storage-v1').unlink()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), repeat_snapshot())
        self.assertEqual([p.stat().st_ino for p in (target, lock)], identities)
        self.assertTrue((self.runtime / '.gpt-firewall-repeat-storage-v1').is_file())

    def test_missing_runtime_assets_refuse_fresh_install(self):
        for relative in ("init.lua", "waf.lua", "config.json", "site.json", "total.json",
                         "drop_ip.log", "rule/cn.json", "rule/header.json", "html/get.html"):
            with self.subTest(asset=relative):
                path = self.runtime / relative
                saved = path.read_bytes()
                path.unlink()
                before = self.state_snapshot()
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.status()["status"], "failed")
                self.assertEqual(self.state_snapshot(), before)
                self.assertFalse(path.exists())
                self.assertFalse(list(self.runtime.glob(".gpt-firewall-backup.*")))
                self.assertFalse(any("-s reload" in call for call in self.calls()))
                path.write_bytes(saved)

    def test_missing_imported_dependency_refuses_without_touching_state(self):
        (self.plugin / "report_store.py").unlink()
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_invalid_json_refuses_without_resetting_configuration(self):
        self.write(self.runtime / "config.json", "{broken json")
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_incomplete_config_refuses_without_resetting_configuration(self):
        self.write_json(self.runtime / "config.json", {"open": True})
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_other_template_without_open_is_supported_and_preserved(self):
        config = json.loads((self.runtime / "config.json").read_text(encoding="utf-8"))
        self.assertNotIn("open", config["other"])
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "success")
        self.assert_storage_prepared(before)

    def test_other_template_with_open_is_supported_and_preserved(self):
        path = self.runtime / "config.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config["other"]["open"] = False
        self.write_json(path, config)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "success")
        self.assert_storage_prepared(before)

    def test_other_template_still_requires_status_and_reqfile(self):
        path = self.runtime / "config.json"
        original = path.read_text(encoding="utf-8")
        for field in ("status", "reqfile"):
            with self.subTest(field=field):
                config = json.loads(original)
                del config["other"][field]
                self.write_json(path, config)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                self.assertIn("响应模板配置不完整", result.stderr)
                self.assertFalse(self.calls())

    def test_feature_templates_still_require_open(self):
        path = self.runtime / "config.json"
        original = path.read_text(encoding="utf-8")
        for key in ("get", "post", "cookie", "user-agent"):
            with self.subTest(template=key):
                config = json.loads(original)
                del config[key]["open"]
                self.write_json(path, config)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                self.assertIn("响应模板配置不完整", result.stderr)
                self.assertFalse(self.calls())

    def test_wrong_package_identity_is_rejected(self):
        self.write_json(self.plugin / "info.json", {"name": "gpt_firewall", "versions": "0.1.21"})
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_wrong_package_version_is_rejected(self):
        self.write_json(self.plugin / "info.json", {"name": "free_waf", "versions": "5.0"})
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_wrong_runtime_entrypoint_is_rejected_before_copying(self):
        self.write(self.plugin / "init.lua", "-- not the legacy runtime entrypoint\n")
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_incompatible_existing_waf_entrypoint_is_rejected(self):
        self.write(self.runtime / "waf.lua", "run_a_different_waf()\n")
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_unknown_complete_runtime_is_rejected_by_source_profile(self):
        unknown_lua = OLD_LUA + "\n-- unknownsuffix\n"
        self.write(self.runtime / "init.lua", unknown_lua)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual(self.status()["diagnostic_code"], "source_profile")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), unknown_lua)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(any("-s reload" in call for call in self.calls()))
        self.assertFalse(list(self.runtime.glob(".gpt-firewall-backup.*")))

    def test_verified_community_runtime_reports_known_community(self):
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "success")
        self.assertEqual(self.status()["source_profile"], "known-community")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), NEW_LUA)
        self.assert_storage_prepared(before)

    def test_rule_schema_failure_preserves_the_invalid_rule_for_manual_repair(self):
        self.write_json(self.runtime / "rule/ip_black.json", {"invalid": "not an array"})
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_scan_black_list_values_are_supported_without_rewriting_rules(self):
        self.write_json(self.runtime / "rule/scan_black.json", {
            "cookie": ["fixture-cookie"], "args": ["fixture-args", "fixture-other"], "header": [],
        })
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "success")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), NEW_LUA)
        self.assert_storage_prepared(before)

    def test_invalid_scan_black_shapes_fail_before_runtime_changes(self):
        invalid = [
            ["not a map"],
            {"cookie": [], "args": []},
            *[{"cookie": value, "args": [], "header": []}
              for value in (None, 1, True, {}, [1], [[]])],
        ]
        for data in invalid:
            with self.subTest(schema=data):
                self.write_json(self.runtime / "rule/scan_black.json", data)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assert_failed_without_runtime_change(result, before)
                self.assertIn("scan_black.json", result.stderr)
                self.assertEqual(self.status()["stage"], "preflight")
                self.assertFalse(self.calls())

    def test_cn_map_is_rejected_without_rewriting_rules(self):
        self.write_json(self.runtime / "rule/cn.json", {"invalid": "expected array"})
        before = self.state_snapshot()
        result = self.run_installer()
        self.assert_failed_without_runtime_change(result, before)
        self.assertIn("cn.json", result.stderr)
        self.assertFalse(self.calls())

    def test_missing_log_directory_is_not_created(self):
        (self.root / "www/wwwlogs/free_waf_log/history.log").unlink()
        (self.root / "www/wwwlogs/free_waf_log").rmdir()
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertFalse((self.root / "www/wwwlogs/free_waf_log").exists())

    def test_missing_panel_nginx_never_falls_back_to_host_nginx(self):
        self.nginx.unlink()
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertFalse(self.calls())

    def test_baseline_nginx_failure_does_not_update_runtime(self):
        self.write(self.root / "fail-baseline-test", "1")
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get('diagnostic_code'), 'nginx_test_failed')

    def test_foreign_active_runtime_path_is_not_rewritten(self):
        self.write(self.include, WAF_INCLUDE.replace("/free_waf/init.lua", "/other_waf/init.lua"))
        self.set_active(True)
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())

    def test_missing_nginx_include_is_not_created(self):
        self.include.unlink()
        self.set_active(False)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.include.exists())
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), NEW_LUA)
        self.assert_storage_prepared(before)
        self.assertFalse(self.status()["waf_active"])
        self.assertFalse(any("-s reload" in call for call in self.calls()))

    def test_missing_include_does_not_bypass_runtime_schema_checks(self):
        self.include.unlink()
        self.set_active(False)
        self.write_json(self.runtime / "site.json", [])
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get("diagnostic_code"), "json_schema")
        self.assertEqual(self.status().get("diagnostic_resource"), "site.json")

    def test_missing_include_does_not_bypass_effective_hook_validation(self):
        self.include.unlink()
        self.set_active(False)
        dump = self.root / "nginx-dump.txt"
        self.write(dump, dump.read_text(encoding="utf-8") + WAF_INCLUDE.replace(
            "/free_waf/waf.lua", "/other_waf/waf.lua"))
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get("diagnostic_code"), "integration_conflict")

    def test_missing_include_supports_compatible_alternative_integration(self):
        self.include.unlink()
        self.set_active(False)
        dump = self.root / "nginx-dump.txt"
        self.write(dump, dump.read_text(encoding="utf-8") + WAF_INCLUDE)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.status()["waf_active"])
        self.assert_storage_prepared(before)
        self.assertFalse(self.include.exists())
        self.assertEqual(len([c for c in self.calls() if "-s reload" in c]), 1)

    def test_empty_existing_include_is_not_treated_as_absent(self):
        self.write(self.include, "")
        self.set_active(False)
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get("diagnostic_code"), "invalid_resource")
        self.assertEqual(self.status().get("diagnostic_resource"), "free_waf.conf")

    @unittest.skipIf(os.name == "nt", "POSIX symlink checks")
    def test_dangling_include_symlink_is_not_treated_as_absent(self):
        self.include.unlink()
        self.include.symlink_to(self.root / "missing-include-target")
        self.set_active(False)
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get("diagnostic_code"), "unsafe_resource")

    def test_preflight_diagnostics_do_not_copy_configured_paths_or_values(self):
        path = self.runtime / "config.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config["reqfile_path"] = "PRIVATE_SECRET_not_absolute"
        self.write_json(path, config)
        self.assert_failed_without_runtime_change(self.run_installer(), self.state_snapshot())
        self.assertEqual(self.status().get("diagnostic_code"), "unsafe_resource")
        self.assertNotIn("PRIVATE_SECRET", json.dumps(self.status()))

    def test_inactive_runtime_update_does_not_reload(self):
        self.set_active(False)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.status()["waf_active"])
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), NEW_LUA)
        self.assert_storage_prepared(before)
        self.assertFalse(any("-s reload" in call for call in self.calls()))

    def test_commented_hooks_do_not_trigger_a_reload(self):
        self.set_active(False)
        dump = self.root / "nginx-dump.txt"
        self.write(dump, dump.read_text(encoding="utf-8") + "\n".join("# " + line for line in WAF_INCLUDE.splitlines()))
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.status()["waf_active"])
        self.assertFalse(any("-s reload" in call for call in self.calls()))

    def test_quoted_hooks_are_recognized_without_rewriting_the_include(self):
        self.write(self.include, WAF_INCLUDE.replace("file /www/server/free_waf/init.lua;", 'file "/www/server/free_waf/init.lua";')
                   .replace("file /www/server/free_waf/waf.lua;", "file '/www/server/free_waf/waf.lua';"))
        self.set_active(True)
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.status()["waf_active"])
        self.assert_storage_prepared(before)

    def test_empty_existing_drop_log_is_supported_and_not_rewritten(self):
        self.write(self.runtime / "drop_ip.log", "")
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_storage_prepared(before)

    def test_identical_init_prepares_storage_without_rewrite_or_reload(self):
        self.write(self.runtime / "init.lua", NEW_LUA)
        target = self.runtime / REPEAT_JSON
        target.parent.mkdir(mode=0o700)
        target.write_bytes(repeat_snapshot())
        target.chmod(0o600)
        (self.runtime / REPEAT_LOCK).touch(mode=0o600)
        before = (self.runtime / "init.lua").stat().st_mtime_ns
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.status()["runtime_changed"])
        self.assertEqual((self.runtime / "init.lua").stat().st_mtime_ns, before)
        self.assertTrue(list(self.runtime.glob(".gpt-firewall-backup.*/storage-migration.json")))
        self.assertTrue((self.runtime / '.statistics/total.json').is_file())
        self.assertFalse(any("-s reload" in call for call in self.calls()))

    def test_candidate_nginx_test_failure_rolls_back_and_reloads_old_runtime(self):
        self.write(self.root / "fail-candidate-test", "1")
        before = self.state_snapshot()
        old_mtime = (self.runtime / "init.lua").stat().st_mtime_ns
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual(self.status()["rollback"], "restored")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), OLD_LUA)
        self.assertAlmostEqual((self.runtime / "init.lua").stat().st_mtime_ns / 1e9, old_mtime / 1e9, places=4)
        self.assert_storage_prepared(before)
        self.assertEqual(len([c for c in self.calls() if "-s reload" in c]), 1)
        self.assertIn("candidate=false", self.calls()[-1])

    def test_candidate_reload_failure_rolls_back_and_attempts_restore_reload(self):
        self.write(self.root / "fail-candidate-reload", "1")
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status().get('diagnostic_code'), 'nginx_reload_failed')
        self.assertEqual(self.status()["rollback"], "restored")
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), OLD_LUA)
        self.assert_storage_prepared(before)
        reloads = [c for c in self.calls() if "-s reload" in c]
        self.assertEqual(len(reloads), 2)
        self.assertIn("candidate=true", reloads[0])
        self.assertIn("candidate=false", reloads[1])

    def test_rollback_reload_failure_is_reported_not_hidden(self):
        self.write(self.root / "fail-candidate-reload", "1")
        self.write(self.root / "fail-rollback-reload", "1")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status()["rollback"], "restore_reload_failed")
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), OLD_LUA)

    def test_active_uninstall_refuses_with_chinese_instructions_and_retains_data(self):
        before = self.state_snapshot()
        result = self.run_installer("uninstall")
        self.assert_failed_without_runtime_change(result, before)
        self.assertRegex(self.status()["message"], r"[\u4e00-\u9fff]")
        self.assertIn("Nginx", self.status()["message"])

    def test_inactive_uninstall_retains_runtime_and_state(self):
        self.set_active(False)
        before = self.state_snapshot()
        result = self.run_installer("uninstall")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status()["status"], "success")
        self.assertEqual((self.runtime / "init.lua").read_text(encoding="utf-8"), OLD_LUA)
        self.assertEqual(self.state_snapshot(), before)
        self.assertTrue(self.plugin.exists())
        self.assertFalse(any("-s reload" in call for call in self.calls()))

    def test_test_root_override_requires_explicit_test_mode(self):
        before = self.state_snapshot()
        result = self.run_installer(test_mode=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(self.calls())

    def test_unknown_operation_fails_with_status_and_no_runtime_changes(self):
        self.assert_failed_without_runtime_change(self.run_installer("update"), self.state_snapshot())

    def test_script_contains_no_network_or_dependency_install_commands(self):
        source = (self.plugin / "install.sh").read_text(encoding="utf-8")
        self.assertNotRegex(source, r"\b(?:wget|curl|apt-get|yum|dnf|pip3?)\b")
        self.assertNotIn("/etc/init.d/nginx", source)
        self.assertNotIn("systemctl", source)

    @unittest.skipIf(os.name == "nt", "POSIX ownership/modes require a POSIX filesystem")
    @unittest.skipUnless(getattr(os, "geteuid", lambda: 1)() == 0,
                         "Mode-600 importer repair requires root, as in aaPanel")
    def test_repairs_importer_directory_modes_and_preserves_runtime_permissions(self):
        self.write(self.plugin / "data/nested/retained.json", "{}")
        original = self.runtime / "init.lua"
        original.chmod(0o640)
        original_mode = stat.S_IMODE(original.stat().st_mode)
        original_owner = (original.stat().st_uid, original.stat().st_gid)
        for path in sorted(self.plugin.rglob("*"), reverse=True):
            path.chmod(0o600)
        self.plugin.chmod(0o600)
        self.addCleanup(lambda: [p.chmod(0o755) for p in [self.plugin, *self.plugin.rglob("*")] if p.is_dir()])
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for directory in [self.plugin, *[p for p in self.plugin.rglob("*") if p.is_dir()]]:
            public_directories = [self.plugin, self.plugin / 'html', self.plugin / 'docs', self.plugin / 'docs/images']
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755 if directory in public_directories else 0o700)
        self.assertEqual(stat.S_IMODE((self.plugin / "install-status.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(original.stat().st_mode), original_mode)
        self.assertEqual((original.stat().st_uid, original.stat().st_gid), original_owner)


class DomesticInstallerTest(unittest.TestCase):
    """Sanitized format fixtures, not redistributed vendor code or user data."""

    def setUp(self):
        OfflineInstallerTest.setUp(self)
        source = (self.plugin / 'install.sh').read_text(encoding='utf-8')
        fixture_hash = hashlib.sha256(OLD_LUA.encode('utf-8')).hexdigest()
        self.write(self.plugin / 'install.sh', source.replace(DOMESTIC_LUA_SHA256, fixture_hash))
        config = json.loads((self.runtime / 'config.json').read_text())
        del config['url_black']
        config['from_data'] = True
        self.write_json(self.runtime / 'config.json', config)
        for name in ('header', 'cookie', 'user_agent_white'):
            (self.runtime / 'rule' / (name + '.json')).unlink()
        self.write_json(self.runtime / 'rule/ip_black.json', [])
        self.write_json(self.runtime / 'domains.json', [])
        self.write_json(self.runtime / 'site.json', {})
        self.original_config = (self.runtime / 'config.json').read_bytes()

    write = staticmethod(OfflineInstallerTest.write)
    write_json = OfflineInstallerTest.write_json
    run_installer = OfflineInstallerTest.run_installer
    set_active = OfflineInstallerTest.set_active
    state_snapshot = OfflineInstallerTest.state_snapshot
    status = OfflineInstallerTest.status

    @staticmethod
    def site_fixture():
        return dict(open=True, log=True, cdn=False, project='', cdn_header=['x-forwarded-for'],
                    retry=6, retry_cycle=60, retry_time=180,
                    disable_php_path=['^/upload/'], disable_path=[], disable_ext=[],
                    disable_upload_ext=['php', 'jsp'], url_white=[], url_rule=[], url_tell=[],
                    disable_rule={name: [] for name in ('url', 'post', 'args', 'cookie', 'user_agent')},
                    cc=dict(open=True, cycle=60, limit=120, endtime=300),
                    get=True, post=True, cookie=True, scan=True, drop_abroad=False, **{'user-agent': True})

    def test_domestic_84_explicitly_migrates_only_missing_contract_fields(self):
        rules = {p.name: p.read_bytes() for p in (self.runtime / 'rule').glob('*.json')}
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((self.runtime / 'config.json').read_text())
        self.assertEqual(config.pop('compatibility_profile'), 'bt-free-waf-8.4')
        self.assertEqual(config.pop('site_aliases'), {})
        self.assertEqual(config.pop('url_black'), {'open': True, 'status': 403})
        self.assertEqual(config, json.loads(self.original_config))
        for name, body in rules.items():
            self.assertEqual((self.runtime / 'rule' / name).read_bytes(), body)
        for name in ('header', 'cookie', 'user_agent_white'):
            self.assertEqual(json.loads((self.runtime / 'rule' / (name + '.json')).read_text()), [])
        self.assertEqual(self.status()['source_profile'], 'bt-free-waf-8.4')
        migration = self.runtime / self.status()['data_migration_backup'] / 'compatibility-migration.json'
        self.assertTrue(migration.is_file())
        self.assertTrue(self.status()['compatibility_warnings'])

    def test_domestic_unknown_code_refused_without_migration(self):
        self.write(self.runtime / 'init.lua', OLD_LUA + '\n-- unknown vendor revision\n')
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse((self.runtime / 'rule/header.json').exists())

    def test_domestic_exception_offsets_domains_and_cdn_selection_preserved(self):
        self.write_json(self.runtime / 'rule/args.json', [[1, 'first', '', 0], [1, 'second', '', 0], [1, 'third', '', 0]])
        self.write_json(self.runtime / 'domains.json', [{'name': 'site.invalid', 'domains': ['alias.invalid']}])
        site = self.site_fixture()
        site.update(cdn=True, cdn_baidu=False)
        site['disable_rule'].update(args=[0], post=[0])
        self.write_json(self.runtime / 'site.json', {'site.invalid': site})
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        migrated = json.loads((self.runtime / 'site.json').read_text())['site.invalid']
        self.assertEqual(migrated['disable_rule']['args'], [0])
        self.assertEqual(migrated['cdn_header_order'], 'last')
        self.assertEqual(migrated['cc'], site['cc'])
        self.assertEqual(json.loads((self.runtime / 'config.json').read_text())['site_aliases'],
                         {'alias.invalid': 'site.invalid'})

    def test_domestic_ambiguous_alias_and_out_of_range_exception_refused(self):
        for mode in ('alias', 'offset', 'permanent_ip'):
            with self.subTest(mode=mode):
                if mode == 'alias':
                    self.write_json(self.runtime / 'domains.json', [
                        {'name': 'a.invalid', 'domains': ['same.invalid']},
                        {'name': 'b.invalid', 'domains': ['same.invalid']}])
                else:
                    self.write_json(self.runtime / 'domains.json', [])
                self.write_json(self.runtime / 'site.json', {'a.invalid': {'disable_rule': {'args': [999]}}}
                                if mode == 'offset' else {})
                ip = [198, 51, 100, 3]
                self.write_json(self.runtime / 'rule/ip_black.json', [[ip, ip]] if mode == 'permanent_ip' else [])
                before = self.state_snapshot()
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.state_snapshot(), before)

    def test_policy_recovery_after_dump_stops_before_domestic_migration(self):
        recovery = self.runtime / '.policy-recovery'
        recovery.mkdir()
        self.write(self.nginx, MOCK_NGINX.replace('    -T) cat', '''    -T)
        printf pending > "$root/www/server/free_waf/.policy-recovery/pending.json"
        cat'''))
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((recovery / 'pending.json').read_bytes(), b'pending')
        self.assertEqual((self.runtime / 'config.json').read_bytes(), self.original_config)
        self.assertFalse((self.runtime / 'rule/header.json').exists())
        self.assertFalse(list(self.runtime.glob('.gpt-firewall-backup.*/compatibility-migration.json')))
        self.assertFalse(any('-s reload' in call for call in OfflineInstallerTest.calls(self)))

    def test_domestic_failure_restores_config_and_created_rules(self):
        self.write(self.root / 'fail-candidate-test', '1')
        before = {str(p.relative_to(self.runtime)): p.read_bytes() for p in self.runtime.rglob('*') if p.is_file()}
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.status()['data_rollback'], 'restored')
        for name, body in before.items():
            self.assertEqual((self.runtime / name).read_bytes(), body)
        for name in ('header', 'cookie', 'user_agent_white'):
            self.assertFalse((self.runtime / 'rule' / (name + '.json')).exists())

    def test_installer_metadata_reads_use_python37_compatible_nofollow(self):
        source = (self.plugin / 'install.sh').read_text(encoding='utf-8')
        self.assertNotIn('.stat(follow_symlinks=False)', source)

    def test_unfinished_migration_blocks_retry_without_mutating_config(self):
        journal = self.runtime / '.gpt-firewall-backup.interrupted/compatibility-migration.json'
        self.write_json(journal, {'profile': 'bt-free-waf-8.4', 'state': 'applying', 'entries': {}})
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state_snapshot(), before)
        self.assertEqual(self.status().get('diagnostic_code'), 'migration_conflict')

    def test_ambiguous_original_exception_semantics_refused_not_guessed(self):
        self.write_json(self.runtime / 'rule/args.json', [[0, 'off', '', 0], [1, 'second', '', 0], [1, 'third', '', 0]])
        site = self.site_fixture()
        site['disable_rule']['args'] = [1]
        self.write_json(self.runtime / 'site.json', {'site.invalid': site})
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state_snapshot(), before)
        self.assertEqual(self.status().get('diagnostic_code'), 'migration_conflict')

    def test_incomplete_site_configuration_is_rejected_not_silently_filled(self):
        self.write_json(self.runtime / 'site.json', {'site.invalid': {'open': True, 'disable_rule': {}}})
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status().get('diagnostic_code'), 'json_schema')

    def test_missing_original_exception_key_is_not_filled_with_an_empty_list(self):
        site = self.site_fixture()
        del site['disable_rule']['cookie']
        self.write_json(self.runtime / 'site.json', {'site.invalid': site})
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status().get('diagnostic_code'), 'json_schema')
        self.assertEqual(self.state_snapshot(), before)

    def test_domain_canonical_site_must_exist_before_migration(self):
        self.write_json(self.runtime / 'domains.json', [{'name': 'missing.invalid', 'domains': ['alias.invalid']}])
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status().get('diagnostic_code'), 'migration_conflict')
        self.assertEqual(self.state_snapshot(), before)

    def test_same_name_alias_is_not_a_substitute_for_missing_canonical_site(self):
        self.write_json(self.runtime / 'domains.json', [{'name': 'missing.invalid', 'domains': []}])
        before = self.state_snapshot()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.status().get('diagnostic_code'), 'migration_conflict')
        self.assertEqual(self.state_snapshot(), before)

    def test_domestic_invalid_global_scalar_values_are_rejected_before_writes(self):
        original = json.loads(self.original_config)
        for path, value in ((('open',), 'false'), (('retry',), True),
                            (('cc', 'limit'), 0), (('cc', 'status'), 799),
                            (('get', 'open'), 'true'), (('get', 'status'), '403')):
            with self.subTest(path=path):
                config = json.loads(json.dumps(original))
                target = config
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                self.write_json(self.runtime / 'config.json', config)
                before = self.state_snapshot()
                result = self.run_installer()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.status().get('diagnostic_code'), 'json_schema')
                self.assertEqual(self.state_snapshot(), before)

    def test_concurrent_rule_edit_after_nginx_test_prevents_candidate_reload(self):
        modified = MOCK_NGINX.replace(
            'if $candidate && [ -e "$root/fail-candidate-test" ]; then exit 1; fi',
            'if $candidate; then printf \'["^/concurrent$"]\\n\' > "$root/www/server/free_waf/rule/url_black.json"; fi')
        self.write(self.nginx, modified)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.runtime / 'rule/url_black.json').read_text()), ['^/concurrent$'])
        self.assertEqual((self.runtime / 'config.json').read_bytes(), self.original_config)
        self.assertFalse(any('candidate=true' in call and '-s reload' in call
                             for call in OfflineInstallerTest.calls(self)))

    def test_data_rollback_does_not_overwrite_a_concurrent_config_edit(self):
        modified = MOCK_NGINX.replace(
            'if $candidate && [ -e "$root/fail-candidate-test" ]; then exit 1; fi',
            'if $candidate && [ -e "$root/fail-candidate-test" ]; then '
            'printf \'{"concurrent":true}\\n\' > "$root/www/server/free_waf/config.json"; exit 1; fi')
        self.write(self.nginx, modified)
        self.write(self.root / 'fail-candidate-test', '1')
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads((self.runtime / 'config.json').read_text()), {'concurrent': True})
        self.assertEqual(self.status()['data_rollback'], 'conflict_or_failed')
        self.assertEqual(self.status()['rollback'], 'restore_data_conflict')
        self.assertFalse(any('-s reload' in call for call in OfflineInstallerTest.calls(self)))

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions require a POSIX filesystem')
    def test_new_rule_files_are_group_readable_not_world_accessible(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in ('cookie', 'header', 'user_agent_white'):
            mode = stat.S_IMODE((self.runtime / 'rule' / (name + '.json')).stat().st_mode)
            self.assertEqual(mode, 0o640)


if __name__ == "__main__":
    unittest.main()
