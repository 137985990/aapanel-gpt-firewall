import datetime
import hashlib
import json
import os
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from itertools import chain
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import ban_store
from report_store import SecurityReports
from tests.test_panel_performance import load_backend


class OperatorReadPathTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.logs = self.root / 'logs'
        self.logs.mkdir()
        self.today = datetime.date.today()
        self.runtime = Mock(return_value=json.dumps(['192.0.2.7', '192.0.2.99']))
        self.backend = load_backend(SimpleNamespace(
            httpGet=self.runtime, returnMsg=lambda status, msg: dict(status=status, msg=msg)))
        self.backend._free_waf_main__management_exchange = self.runtime
        self.backend._free_waf_main__path = str(self.root) + os.sep
        self.backend._free_waf_main__PATH = str(self.root) + os.sep
        self.backend._free_waf_main__free_waf_log_dir = str(self.logs)
        self.backend._free_waf_main__ban_store_module = lambda: ban_store
        self.backend._security_reports = SecurityReports(self.root / 'cache', ttl=300)
        stack.callback(self.backend._security_reports.close)
        stack.enter_context(patch.dict('sys.modules', {'maxminddb': None}))
        self.blacklist_reads = []
        path_open = Path.open

        def record_read(path, *args, **kwargs):
            if path.name == 'ip_black.json' and (args[0] if args else kwargs.get('mode', 'r')) == 'r':
                self.blacklist_reads.append(path)
            return path_open(path, *args, **kwargs)

        stack.enter_context(patch.object(Path, 'open', record_read))

        def local(path):
            if str(path) == '/www/wwwlogs/free_waf_log/':
                return self.logs
            if str(path) == '/www/server/free_waf/drop_ip.log':
                return self.root / 'drop_ip.log'
            return path

        scandir, exists, read = os.scandir, os.path.exists, open
        self.log_opens = []

        def open_fixture(path, *args, **kwargs):
            path = local(path)
            if Path(path).suffix == '.log':
                self.log_opens.append(Path(path).name)
            return read(path, *args, **kwargs)

        stack.enter_context(patch('os.scandir', lambda path: scandir(local(path))))
        stack.enter_context(patch('os.path.exists', lambda path: exists(local(path))))
        stack.enter_context(patch('builtins.open', open_fixture))
        regular_open = self.backend._free_waf_main__open_regular_file

        def open_regular_fixture(path):
            if Path(path).suffix == '.log':
                self.log_opens.append(Path(path).name)
            return regular_open(path)

        stack.enter_context(patch.object(self.backend, '_free_waf_main__open_regular_file', open_regular_fixture))

    def waf_file(self, site, ips, days_ago=0):
        day = self.today - datetime.timedelta(days=days_ago)
        rows = [[str(day) + ' 01:02:03', ip, 'GET', '/event', 'fixture', 'cc'] for ip in ips]
        path = self.logs / ('%s_%s.log' % (site, day))
        self.write_rows(path, rows)
        return path

    @staticmethod
    def write_rows(path, rows):
        path.write_bytes(b''.join((json.dumps(row) + '\n').encode('ascii') for row in rows))

    def report_cycles(self, endpoint, hits_key):
        self.waf_file('one.invalid', ['192.0.2.7', '192.0.2.8'])
        now = int(time.time())
        self.write_rows(self.root / 'drop_ip.log', [
            [now - 10, '192.0.2.7', 'one.invalid', '/one', 60, 'cc'],
            [now - 5, '192.0.2.7', 'one.invalid', '/two', 60, 'manual_temp']])

        for force, cached in (('0', False), ('0', True), ('1', False)):
            result = endpoint(SimpleNamespace(force=force))
            self.assertIs(result['cached'], cached)
            self.assertEqual(result['summary']['active_bans'], 2)
        self.assertEqual(self.runtime.call_count, 3)

        self.runtime.reset_mock()
        history = []
        for force, cached in (('0', False), ('0', True), ('1', False)):
            self.log_opens.clear()
            result = endpoint(SimpleNamespace(force=force, history_only='1'))
            self.assertEqual(self.runtime.call_count, 0, 'history requested live bans')
            self.assertIs(result['cached'], cached, 'cache shared across modes')
            self.assertEqual(bool(self.log_opens), not cached)
            self.assertIsNone(result['summary']['active_bans'])
            self.assertEqual(result['summary'][hits_key], 2)
            history.append(result)

        self.log_opens.clear()
        legacy = endpoint(SimpleNamespace(history_only='0'))
        self.assertTrue(legacy['cached'])
        self.assertEqual(legacy['summary']['active_bans'], 2)
        self.assertEqual(self.runtime.call_count, 1)
        self.assertEqual(self.log_opens, [])
        return history

    def test_overview_history_keeps_trends_dynamics_and_grouped_bans_without_live_reads(self):
        for report in self.report_cycles(self.backend.get_overview_report, 'total_protection'):
            self.assertIsNone(report['active_bans'])
            self.assertNotIn('_blocked_history', report)
            self.assertEqual(sum(day['count'] for day in report['trend']), 2)
            self.assertEqual({row['ip'] for row in report['dynamics']}, {'192.0.2.7', '192.0.2.8'})
            self.assertEqual(len(report['blocked_ips']), 1)
            row = report['blocked_ips'][0]
            self.assertEqual((row['ip'], row['total_count'], row['reason']), ('192.0.2.7', 2, 'manual_temp'))
            self.assertIsNone(row['active'])

    def test_dashboard_history_keeps_summaries_without_live_reads(self):
        for report in self.report_cycles(self.backend.get_report_dashboard_summary, 'total_hits'):
            self.assertEqual(report['summary']['unique_ips'], 2)
            self.assertEqual(report['top_sites'], [dict(site='one.invalid', count=2)])

    def test_history_response_never_relays_live_claims_from_a_cached_payload(self):
        for endpoint in (self.backend.get_overview_report, self.backend.get_report_dashboard_summary):
            with self.subTest(endpoint=endpoint.__name__):
                payload = dict(cached=True, summary={'active_bans': 2})
                if endpoint == self.backend.get_overview_report:
                    payload.update(active_bans=2, blocked_ips=[
                        dict(ip='192.0.2.7', active=True, count_24h=2, total_count=2),
                        dict(ip='192.0.2.99', active=True, count_24h=0, total_count=0)])
                self.backend._security_reports = SimpleNamespace(get=lambda *args, **kwargs: payload)
                report = endpoint(SimpleNamespace(history_only='1'))
                self.assertIsNone(report['summary']['active_bans'])
                if 'blocked_ips' in report:
                    self.assertIsNone(report['active_bans'])
                    self.assertEqual([(r['ip'], r['active']) for r in report['blocked_ips']], [('192.0.2.7', None)])
        self.runtime.assert_not_called()

    def evidence(self, **values):
        args = dict(view='evidence', include_coverage='1', days='1')
        args.update(values)
        return self.backend.get_ip_stats(SimpleNamespace(**args))

    def canonical(self, **values):
        args = dict(ip_match='canonical', ip='192.0.2.1', days='1')
        args.update(values)
        return self.backend.get_report_search(SimpleNamespace(**args))

    def config(self, *sites):
        (self.root / 'site.json').write_text(json.dumps({site: {} for site in sites}), encoding='utf-8')

    def test_scoped_evidence_ranks_within_site_and_reads_only_its_log(self):
        focus, quiet, shared = 'focus.invalid', '198.51.100.11', '192.0.2.10'
        noisy = ['busy%d.invalid' % n for n in range(6)] + ['archive.invalid', focus + '.old']
        self.config(focus, 'idle.invalid', *noisy[:6])
        all_ips = ['192.0.2.%d' % n for n in range(1, 61)] * 4
        paths = [self.waf_file(site, all_ips) for site in noisy]
        selected = self.waf_file(focus, [quiet, quiet, shared])
        self.waf_file('old.invalid', [quiet], days_ago=1)
        (self.root / 'rule').mkdir()
        (self.root / 'rule/ip_black.json').write_text('[[[192,0,2,10],[192,0,2,10]]]', encoding='utf-8')

        legacy = self.backend.get_ip_stats(SimpleNamespace(days='1', include_coverage='1'))
        self.assertEqual(set(legacy), {'rows', 'coverage'})
        self.assertEqual(len(legacy['rows']), 50)
        self.assertTrue(all('enforcement_ip' not in row for row in legacy['rows']))
        self.assertNotIn(quiet, [row['ip'] for row in legacy['rows']])
        self.assertTrue(next(row['is_banned'] for row in legacy['rows'] if row['ip'] == shared))
        self.assertEqual(len(self.blacklist_reads), 1)
        self.assertEqual((legacy['coverage']['scanned_files'], legacy['coverage']['scanned_lines']), (9, 1923))
        self.assertEqual(legacy['coverage']['scanned_bytes'], sum(p.stat().st_size for p in paths + [selected]))

        self.blacklist_reads.clear()
        result = self.evidence(siteName=focus)
        self.assertEqual((result.get('view'), result.get('site')), ('evidence', focus))
        self.assertEqual(result['site_options'], sorted(noisy + [focus, 'idle.invalid']))
        self.assertEqual([(r['ip'], r['count'], r['types'], r['sites']) for r in result['rows']],
                         [(quiet, 2, {'cc': 2}, [focus]), (shared, 1, {'cc': 1}, [focus])])
        self.assertTrue(all('is_banned' not in row for row in result['rows']))
        self.assertEqual(self.blacklist_reads, [])
        self.runtime.assert_not_called()
        coverage = result['coverage']
        self.assertFalse(coverage['partial'])
        self.assertEqual((coverage['scanned_files'], coverage['scanned_lines'], coverage['scanned_bytes']),
                         (1, 3, selected.stat().st_size))

    def test_invalid_evidence_controls_never_fall_back_to_all_sites(self):
        self.config('one.invalid')
        self.waf_file('one.invalid', ['192.0.2.1'])
        # An invalid mode must not reach either the legacy or the scoped readers.
        self.backend._free_waf_main__ban_store = Mock(return_value=None)
        self.backend._free_waf_main__get_rule = Mock(return_value=[])
        for key, values in (
                ('siteName', (None, False, 0, [], {}, ' ', 'one.invalid ', 'one/invalid', '.bad', 'a..b', 'a' * 254)),
                ('days', (None, False, 0, '31', ' 1', '1.5', '01', [])),
                ('view', ('unknown', None, '', []))):
            for value in values:
                with self.subTest(key=key, value=value):
                    result = self.evidence(**{key: value})
                    self.assertIsInstance(result, dict)
                    self.assertIs(result.get('status'), False)
                    self.assertFalse(result.get('rows'))
        self.assertEqual(self.log_opens, [])
        self.backend._free_waf_main__ban_store.assert_not_called()
        self.backend._free_waf_main__get_rule.assert_not_called()
        self.runtime.assert_not_called()

    def test_omitted_or_empty_site_is_global_but_exact_scopes_never_widen(self):
        self.config('idle.invalid')
        self.waf_file('one.invalid', ['192.0.2.1'])
        self.waf_file('one.invalid.old', ['192.0.2.2'])
        self.waf_file('retired.invalid', ['192.0.2.3'], days_ago=1)
        self.waf_file('bad site', ['192.0.2.4'])
        for args in ({}, {'siteName': ''}):
            result = self.evidence(**args)
            self.assertEqual(result['site'], '')
            self.assertEqual({r['ip'] for r in result['rows']}, {'192.0.2.1', '192.0.2.2'})
            self.assertEqual(result['site_options'], ['idle.invalid', 'one.invalid', 'one.invalid.old'])
        self.assertEqual(self.evidence(siteName='retired.invalid', days=2)['rows'][0]['sites'], ['retired.invalid'])
        for site in ('idle.invalid', 'One.invalid', 'one', 'retired.invalid', 'absent.invalid'):
            result = self.evidence(siteName=site)
            self.assertEqual((result['site'], result['rows'], result['coverage']['scanned_files']), (site, [], 0))
            if site != 'idle.invalid':
                self.assertIs(result.get('status'), False)
                self.assertEqual(result.get('site_options', []), [])

    def test_evidence_reports_unusable_rows_and_partial_options_separately(self):
        site = 'history.invalid'
        (self.root / 'site.json').write_text('{', encoding='ascii')
        path = self.waf_file(site, ['192.0.2.1', 'not-an-ip'])
        with path.open('ab') as stream:
            stream.write(b'null\nbad json\n')
        result = self.evidence(siteName=site)
        self.assertEqual(result['site_options'], [site])
        self.assertEqual([r['ip'] for r in result['rows']], ['192.0.2.1'])
        coverage = result['coverage']
        self.assertTrue(coverage['site_options_partial'])
        self.assertTrue(coverage['partial'])
        self.assertEqual((coverage['scanned_lines'], coverage['invalid_lines']), (4, 3))

    def test_evidence_distinguishes_top_50_from_incomplete_input(self):
        self.config('idle.invalid')
        site = 'active.invalid'
        self.waf_file(site, ['192.0.2.%d' % n for n in range(1, 62)])
        result = self.evidence()
        self.assertEqual(len(result['rows']), 50)
        self.assertFalse(result['coverage']['partial'])
        self.assertTrue(result['coverage'].get('rows_limited'))
        self.assertFalse(result['coverage']['site_options_partial'])
        self.backend.LEGACY_LOG_MAX_LINES = 2
        result = self.evidence()
        self.assertEqual(result['coverage']['scanned_lines'], 2)
        self.assertTrue(result['coverage']['partial'])
        self.assertFalse(result['coverage']['rows_limited'])
        self.assertEqual(result['site_options'], [site, 'idle.invalid'])

    def test_directory_failure_does_not_report_complete_site_choices(self):
        self.config('idle.invalid')
        with patch('os.scandir', side_effect=PermissionError('fixture')):
            result = self.evidence()
        self.assertEqual((result['rows'], result['site_options']), ([], ['idle.invalid']))
        self.assertTrue(result['coverage']['partial'])
        self.assertTrue(result['coverage']['site_options_partial'])

    def test_exhausting_the_log_budget_does_not_open_remaining_files_for_controls(self):
        self.config('idle.invalid')
        for site in ('a.invalid', 'b.invalid', 'c.invalid'):
            self.waf_file(site, ['192.0.2.9'] * 3)
        self.backend.LEGACY_LOG_MAX_LINES = 1
        result = self.evidence()
        self.assertTrue(result['coverage']['partial'])
        self.assertEqual((result['coverage']['scanned_files'], result['coverage']['scanned_lines']), (1, 1))
        self.assertEqual(len(self.log_opens), 1)
        self.assertEqual(result['site_options'], ['a.invalid', 'b.invalid', 'c.invalid', 'idle.invalid'])

    def test_evidence_ip_shortcut_finds_original_ipv6_spellings_across_pages(self):
        site, canonical = 'one.invalid', '2001:db8:ab::beef'
        expanded = '2001:0DB8:00AB:0000:0000:0000:0000:BEEF'
        mixed, neighbor = '2001:Db8:Ab::bEEf', '2001:db8:ab::bef0'
        spellings = [expanded] * 6 + [mixed] * 5 + [canonical]
        self.config(site)
        self.waf_file(site, spellings + [neighbor, 'not-an-ip'])
        self.waf_file('other.invalid', [canonical])
        selected = self.evidence(siteName=site)['rows'][0]
        self.assertEqual((selected['ip'], selected['count']), (canonical, 12))
        args = dict(siteName=site, days='1', ip=selected['ip'], limit='10')

        legacy = self.backend.get_report_search(SimpleNamespace(**args))
        self.assertEqual([row['ip'] for row in legacy['rows']], [canonical])
        pages = [self.backend.get_report_search(SimpleNamespace(ip_match='canonical', p=p, **args)) for p in (1, 2)]
        self.assertEqual([len(page['rows']) for page in pages], [10, 2])
        self.assertEqual([page['has_more'] for page in pages], [True, False])
        rows = pages[0]['rows'] + pages[1]['rows']
        self.assertCountEqual([row['ip'] for row in rows], spellings)
        self.assertEqual({row['site'] for row in rows}, {site})
        reverse = self.backend.get_report_search(SimpleNamespace(
            siteName=site, days=1, ip=mixed, ip_match='canonical'))
        self.assertCountEqual([row['ip'] for row in reverse['rows']], spellings)
        self.runtime.assert_not_called()

    def test_canonical_shortcut_rejects_invalid_ip_or_scope_before_reading_logs(self):
        self.waf_file('one.invalid', ['192.0.2.1'])
        for params in ([{}] + [dict(ip=value) for value in ('', ' ', None, 0, [], 'not-an-ip',
                                                             '192.0.2.0/24', 'fe80::1%eth0')]
                       + [dict(ip='192.0.2.1', siteName=value) for value in (' ', None, '/bad')]):
            with self.subTest(params=params):
                result = self.backend.get_report_search(SimpleNamespace(ip_match='canonical', **params))
                self.assertIs(result.get('status'), False)
                self.assertFalse(result.get('rows'))
        self.assertEqual(self.log_opens, [])

    def test_malformed_explicit_search_controls_do_not_touch_logs(self):
        self.waf_file('one.invalid', ['192.0.2.1'])
        bad = [dict(ip_match=value) for value in ('', None, False, 0, [], {}, 'exact', ' canonical')]
        bad += [dict(days=value) for value in (None, False, True, 0, 31, ' 1', '01', '1.5', 1.0, [])]
        with patch('os.scandir', wraps=os.scandir) as listings:
            for params in bad:
                with self.subTest(params=params):
                    result = self.canonical(**params)
                    self.assertIs(result.get('status'), False)
                    self.assertFalse(result.get('rows'))
            listings.assert_not_called()
        self.assertEqual(self.log_opens, [])
        self.runtime.assert_not_called()

    def test_omitted_search_mode_keeps_legacy_day_coercion_and_text_filters(self):
        ip = '2001:0DB8:0:0:0:0:0:1'
        self.waf_file('one.invalid', [ip, '2001:db8::1'], days_ago=2)
        for days in ('not-a-day', ' 3', None):
            result = self.backend.get_report_search(SimpleNamespace(days=days, ip=' ' + ip, siteName=' one.invalid '))
            self.assertEqual([r['ip'] for r in result['rows']], [ip])

    def test_mapping_requests_distinguish_absent_controls_from_explicit_null(self):
        class PanelArgs(dict):
            __getattr__ = dict.get

        self.config('one.invalid')
        self.waf_file('one.invalid', ['192.0.2.1'], days_ago=6)
        self.waf_file('two.invalid', ['192.0.2.1'], days_ago=7)
        for args in (PanelArgs(ip='192.0.2.1'), PanelArgs(ip='192.0.2.1', ip_match='canonical')):
            with self.subTest(args=args):
                result = self.backend.get_report_search(args)
                self.assertEqual([r['site'] for r in result.get('rows', [])], ['one.invalid'])
        ranked = self.backend.get_ip_stats(PanelArgs(view='evidence'))
        self.assertEqual([r['sites'] for r in ranked.get('rows', [])], [['one.invalid']])
        self.log_opens.clear()
        for args in (PanelArgs(ip='192.0.2.1', ip_match=None),
                     PanelArgs(ip='192.0.2.1', ip_match='canonical', days=None)):
            self.assertIs(self.backend.get_report_search(args).get('status'), False)
        self.assertEqual(self.log_opens, [])

    def test_global_evidence_search_excludes_the_same_ineligible_files_before_the_file_cap(self):
        site, ip = 'one.invalid', '192.0.2.1'
        self.config(site)
        valid = self.waf_file(site, [ip])
        self.waf_file('zzz bad site', [ip] * 3)
        (self.logs / ('zzz.dir_%s.log' % self.today)).mkdir()
        self.waf_file('outside.invalid', [ip], days_ago=1)
        self.backend.LEGACY_LOG_MAX_FILES = 1
        ranked, search = self.evidence(), self.canonical()
        self.assertEqual([(row['ip'], row['count']) for row in ranked['rows']], [(ip, 1)])
        self.assertEqual([row['site'] for row in search['rows']], [site])
        self.assertEqual(self.log_opens, [valid.name, valid.name])
        for result in (ranked, search):
            coverage = result['coverage']
            self.assertIs(coverage['partial'], False)
            self.assertEqual((coverage['scanned_files'], coverage['scanned_lines'], coverage['scanned_bytes']),
                             (1, 1, valid.stat().st_size))
        self.assertIs(search['total_exact'], True)

    def test_unusable_rows_have_the_same_coverage_even_if_they_do_not_match_the_search_ip(self):
        site, ip = 'one.invalid', '192.0.2.1'
        self.config(site)
        path = self.waf_file(site, [ip, 'not-an-ip', '192.0.2.2'])
        with path.open('ab') as stream:
            stream.write(b'null\nbad json\n["short"]\n[0,"192.0.2.1","GET","/","fixture","cc"]\n'
                         b'["time","192.0.2.1","GET","/","fixture",{}]\n')
        for scope in ({}, dict(siteName=site)):
            with self.subTest(scope=scope):
                ranked, search = self.evidence(**scope), self.canonical(**scope)
                for result in (ranked, search):
                    coverage = result['coverage']
                    self.assertIs(coverage['partial'], True)
                    self.assertEqual((coverage['scanned_files'], coverage['scanned_lines'],
                                      coverage['scanned_bytes'], coverage.get('invalid_lines')),
                                     (1, 8, path.stat().st_size, 6))
                self.assertEqual(next(r['count'] for r in ranked['rows'] if r['ip'] == ip), 1)
                self.assertEqual([r['ip'] for r in search['rows']], [ip])
                self.assertIs(search['total_exact'], False)

    def test_existing_empty_and_missing_log_roots_do_not_have_the_same_evidence_coverage(self):
        site = 'idle.invalid'
        self.config(site)
        for missing in (False, True):
            if missing:
                self.logs.rmdir()
            for scope in ({}, dict(siteName=site)):
                with self.subTest(missing=missing, scope=scope):
                    ranked, search = self.evidence(**scope), self.canonical(**scope)
                    for result in (ranked, search):
                        self.assertEqual(result['rows'], [])
                        self.assertEqual(result['coverage']['scanned_files'], 0)
                        self.assertIs(result['coverage']['partial'], missing)
                    self.assertEqual(search['total'], 0)
                    self.assertIs(search['total_exact'], not missing)
        self.assertEqual(self.log_opens, [])

    def test_missing_day_is_not_exact_if_the_root_disappears_during_lookup(self):
        site = 'idle.invalid'
        self.config(site)
        daily_path = str(self.logs / ('%s_%s.log' % (site, self.today)))
        lstat = os.lstat

        def lose_root(path, *args, **kwargs):
            if path == daily_path and self.logs.exists():
                self.logs.rmdir()
            return lstat(path, *args, **kwargs)

        for endpoint in (self.evidence, self.canonical):
            with self.subTest(endpoint=endpoint.__name__):
                self.logs.mkdir(exist_ok=True)
                with patch('os.lstat', lose_root):
                    result = endpoint(siteName=site)
                self.assertFalse(self.logs.exists())
                self.assertEqual(result['rows'], [])
                self.assertIs(result['coverage']['partial'], True)
                if 'total_exact' in result:
                    self.assertIs(result['total_exact'], False)

    def test_changed_root_discards_filenames_discovered_under_the_old_identity(self):
        site = 'one.invalid'
        self.config(site)
        self.waf_file(site, ['192.0.2.1'])
        with patch.object(os.path, 'samestat', return_value=False):
            for scope in ({}, dict(siteName=site)):
                for endpoint in (self.evidence, self.canonical):
                    with self.subTest(endpoint=endpoint.__name__, scope=scope):
                        result = endpoint(**scope)
                        self.assertEqual(result['rows'], [])
                        self.assertIs(result['coverage']['partial'], True)
                        self.assertEqual(result['coverage']['scanned_files'], 0)
        self.assertEqual(self.log_opens, [])

    def test_unreadable_day_keeps_usable_days_without_claiming_exact_coverage(self):
        site, ip = 'one.invalid', '192.0.2.1'
        self.config(site)
        denied = self.waf_file(site, [ip] * 3)
        good = self.waf_file(site, [ip], days_ago=1)
        regular_open = self.backend._free_waf_main__open_regular_file
        for error in (PermissionError, ValueError):
            def read(path):
                if Path(path) == denied:
                    raise error('unreadable fixture')
                return regular_open(path)

            with patch.object(self.backend, '_free_waf_main__open_regular_file', read):
                for scope in ({}, dict(siteName=site)):
                    with self.subTest(error=error.__name__, scope=scope):
                        ranked, search = self.evidence(days=2, **scope), self.canonical(days=2, **scope)
                        self.assertEqual([r['count'] for r in ranked['rows']], [1])
                        self.assertEqual([r['ip'] for r in search['rows']], [ip])
                        self.assertIs(search['total_exact'], False)
                        for result in (ranked, search):
                            c = result['coverage']
                            self.assertEqual((c['scanned_files'], c['scanned_lines'], c['scanned_bytes'],
                                              c['invalid_lines'], c['partial']), (2, 1, good.stat().st_size, 0, True))

    def test_canonical_search_stops_at_the_same_read_budgets_as_rankings(self):
        self.config()
        for site in ('a.invalid', 'b.invalid', 'c.invalid'):
            path = self.waf_file(site, ['192.0.2.1'] * 3)
        for limit, value, files, lines in (('LEGACY_LOG_MAX_LINES', 1, 1, 1),
                                           ('LEGACY_LOG_MAX_BYTES', path.stat().st_size, 1, 3),
                                           ('LEGACY_LOG_MAX_FILES', 1, 1, 3), ('LEGACY_LOG_MAX_SECONDS', -1, 0, 0)):
            with self.subTest(limit=limit), patch.object(self.backend, limit, value):
                self.log_opens.clear()
                ranked, search = self.evidence(), self.canonical()
                for result in (ranked, search):
                    coverage = result['coverage']
                    self.assertEqual((coverage['scanned_files'], coverage['scanned_lines'], coverage['partial']),
                                     (files, lines, True))
                self.assertEqual(len(self.log_opens), 2 * files)
                self.assertEqual(search['total'], sum(r['count'] for r in ranked['rows']))
                self.assertIs(search['total_exact'], False)

    def test_paging_a_complete_evidence_sample_does_not_make_its_total_partial(self):
        self.config()
        self.waf_file('one.invalid', ['192.0.2.1'] * 14 + ['192.0.2.2'])
        count = self.evidence()['rows'][0]['count']
        for page, size, more in ((1, 10, True), (2, 4, False)):
            result = self.canonical(p=page, limit=10)
            self.assertEqual((len(result['rows']), result['has_more'], result['total']), (size, more, count))
            self.assertIs(result['coverage']['partial'], False)
            self.assertIs(result['total_exact'], True)

    def test_selected_site_days_survive_a_truncated_site_listing_without_widening(self):
        site, ip = 'history.invalid', '192.0.2.1'
        self.config('configured.invalid')
        paths = [self.waf_file(site, [ip], days_ago=i) for i in (0, 1)]
        self.waf_file(site, [ip], days_ago=2)
        self.waf_file(site + '.old', [ip])
        scandir = os.scandir
        unrelated_seen = []

        @contextmanager
        def crowded(path):
            def unrelated():
                for n in range(4100):
                    unrelated_seen.append(n)
                    yield SimpleNamespace(name='unrelated-%d.txt' % n)

            with scandir(path) as entries:
                yield chain(unrelated(), entries)

        with patch('os.scandir', crowded):
            ranked = self.evidence(siteName=site, days=2)
            self.assertEqual([(r['ip'], r['count']) for r in ranked['rows']], [(ip, 2)])
            self.assertEqual(ranked['site_options'], ['configured.invalid', site])
            self.assertIs(ranked['coverage']['site_options_partial'], True)
            self.assertGreater(len(unrelated_seen), 0)
            self.assertLessEqual(len(unrelated_seen), 4097)
            listing_size = len(unrelated_seen)
            search = self.canonical(siteName=site, days=2)
            self.assertEqual(len(unrelated_seen), listing_size)
        self.assertEqual([r['site'] for r in search['rows']], [site, site])
        for result in (ranked, search):
            coverage = result['coverage']
            self.assertEqual((coverage['scanned_files'], coverage['scanned_lines'], coverage['partial']),
                             (2, 2, False))
        self.assertEqual(self.log_opens, [p.name for p in paths] * 2)
        self.assertIs(search['total_exact'], True)

    def test_listing_failure_only_limits_choices_when_named_files_are_readable(self):
        site, ip = 'one.invalid', '192.0.2.1'
        self.config('idle.invalid')
        self.waf_file(site, [ip])
        with patch('os.scandir', side_effect=PermissionError('fixture')):
            ranked, search = self.evidence(siteName=site), self.canonical(siteName=site)
            global_search = self.canonical()
        self.assertEqual([(r['ip'], r['count']) for r in ranked['rows']], [(ip, 1)])
        self.assertEqual(ranked['site_options'], ['idle.invalid', site])
        self.assertIs(ranked['coverage']['site_options_partial'], True)
        self.assertIs(ranked['coverage']['partial'], False)
        self.assertEqual((search['total'], search['total_exact']), (1, True))
        self.assertEqual((global_search['total'], global_search['total_exact']), (0, False))
        self.assertIs(global_search['coverage']['partial'], True)

    def test_evidence_exposes_the_enforcement_ip_without_merging_mapped_and_native_history(self):
        site, ip = 'one.invalid', '192.0.2.1'
        mapped, original = '::ffff:c000:201', '0:0:0:0:0:FFFF:192.0.2.1'
        self.config(site)
        path = self.waf_file(site, [mapped, original, ip, '2001:DB8::A', 'not-an-ip'])
        before = path.read_bytes()
        ranked = self.evidence()
        self.assertEqual({r['ip']: (r['count'], r.get('enforcement_ip')) for r in ranked['rows']},
                         {mapped: (2, ip), ip: (1, ip), '2001:db8::a': (1, '2001:db8::a')})
        self.assertCountEqual([r['ip'] for r in self.canonical(ip=mapped)['rows']], [original, mapped])
        self.assertEqual([r['ip'] for r in self.canonical(ip=ip)['rows']], [ip])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.blacklist_reads, [])
        self.runtime.assert_not_called()

    def quick_config(self):
        files = {'config.json': b'{"open":true}',
                 'site.json': b'{"z.invalid":{"open":true},"a.invalid":{"open":false}}',
                 'rule/ip_white.json': b'[[[192,0,2,1],[192,0,2,8]]]'}
        (self.root / 'rule').mkdir(exist_ok=True)
        for name, body in files.items():
            (self.root / name).write_bytes(body)
        return b'\0'.join(files[name] for name in ('config.json', 'site.json', 'rule/ip_white.json'))

    def quick_context(self):
        read = getattr(self.backend, 'get_quick_ban_context', None)
        self.assertTrue(callable(read), 'quick-ban context endpoint missing')
        return read(SimpleNamespace())

    def test_quick_context_matches_write_revision_without_collecting_active_bans(self):
        raw = self.quick_config()
        revision = hashlib.sha256(raw).hexdigest()
        transport = self.backend._free_waf_main__ban_runtime_request = Mock(return_value=dict(
            status=True, schema_version=1, rows=[], coverage={'partial': False},
            policy_signature=hashlib.md5(raw).hexdigest()))
        (self.root / 'rule/ip_black.json').write_bytes(b'[]')
        (self.root / '.repeat-bans').mkdir()
        for name, field in (('manual_site_bans.json', 'entries'), ('.repeat-bans/repeat_bans.json', 'bans')):
            (self.root / name).write_text(json.dumps(dict(version=1, revision='0' * 32, **{field: []})))
        (self.root / '.repeat-bans/repeat_bans.json').chmod(0o600)

        def contents():
            return {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

        before = contents()
        reload_nginx = self.backend._free_waf_main__checked_nginx_reload = Mock(side_effect=AssertionError)
        with patch.object(self.backend, '_free_waf_main__open_regular_file',
                          wraps=self.backend._free_waf_main__open_regular_file) as opens, \
                patch.object(ban_store.BanEscalationStore, '_read_bytes', autospec=True,
                             side_effect=ban_store.BanEscalationStore._read_bytes) as snapshots:
            legacy = self.backend.get_active_bans(None)
            sites = self.backend.get_risk_advice_sites(None)
            self.assertEqual(legacy['config_revision'], revision)
            self.assertTrue(sites['status'])
            self.assertCountEqual([Path(args[0]).name for args, _ in opens.call_args_list],
                                  ['config.json', 'site.json', 'ip_white.json', 'ip_black.json', 'site.json'])
            self.assertEqual((snapshots.call_count, transport.call_count), (2, 1))
            opens.reset_mock()
            snapshots.reset_mock()
            transport.reset_mock()

            self.assertEqual(self.quick_context(), dict(status=True, config_revision=revision,
                                                        sites=['a.invalid', 'z.invalid']))
            self.assertCountEqual([Path(args[0]).name for args, _ in opens.call_args_list],
                                  ['config.json', 'site.json', 'ip_white.json'])
            self.assertEqual((snapshots.call_count, transport.call_count), (0, 0))
        self.assertEqual(contents(), before, 'preflight created a lock or changed stored data')
        self.runtime.assert_not_called()
        reload_nginx.assert_not_called()

    def test_quick_context_rejects_bad_policy_without_issuing_a_revision_or_sites(self):
        for name, body in (('config.json', b'['), ('config.json', b'null'),
                           ('site.json', b'{"bad/name":{}}'), ('site.json', b'{"one.invalid":[]}'),
                           ('site.json', b'{"a":{},"a":{}}'), ('rule/ip_white.json', b'{}'),
                           ('rule/ip_white.json', b'[[[192,0,2,3],[192,0,2,1]]]'),
                           ('rule/ip_white.json', b'[[[192,0,2,true],[192,0,2,3]]]')):
            with self.subTest(name=name, body=body):
                self.quick_config()
                (self.root / name).write_bytes(body)
                result = self.quick_context()
                self.assertIs(result['status'], False)
                self.assertNotIn('sites', result)
                self.assertNotIn('config_revision', result)
                self.assertFalse((self.root / '.endpoint-policy.lock').exists())


if __name__ == '__main__':
    unittest.main()
