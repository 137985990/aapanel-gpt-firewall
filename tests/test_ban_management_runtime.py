"""Run the new loopback snapshot in embedded LuaJIT, without an Nginx process."""
import re
import unittest
from pathlib import Path

from tests import test_cc_scope as fixtures


class BanManagementRuntimeTest(unittest.TestCase):
    def setUp(self):
        fixtures.CCScopeTest.setUp(self)
        self.source = (Path(__file__).resolve().parents[1] / 'init.lua').read_text(encoding='utf-8')
        found = re.search(r'(?m)^function registration_guard_state_key\(.*?\nend', self.source, re.S)
        self.lua.execute(found.group(0))
        self.lua.execute('''
            cpath='fixture/'
            ngx.time=function() return now end; ngx.now=ngx.time
            config.open=true; config.retry=6; config.cc.open=true
            site_config['a.example'].open=true; site_config['b.example'].open=true
            ip_white_rules={}
            manual_site_ban_state={valid=true,policy_signature=string.rep('d',32),
                snapshot={revision=string.rep('e',32),entries={}}}
            repeat_ban_cache={}
            ngx.md5=function(value) return value end
            ngx.req={get_method=function() return 'POST' end}
            repeat_ban_snapshot=function() error('read must not initialize repeat state') end
            repeat_ban_rows=function() error('read must not initialize repeat state') end
        ''')

    def load(self):
        names = ('ban_management_registration_identity', 'ban_management_enforcement',
                 'get_active_bans_runtime', 'remove_active_ban_runtime', 'ban_management_response')
        for name in names:
            found = re.search(r'(?m)^function ' + name + r'\(.*?\nend', self.source, re.S)
            self.assertIsNotNone(found, name + ' runtime API missing')
            self.lua.execute(found.group(0))

    def test_snapshot_is_scoped_and_does_not_mutate_shared_memory(self):
        self.load()
        self.lua.execute('''
            local key=cc_state_key('ban','a.example',ip)
            ngx.shared.free_waf_drop_ip:set(key,1,60)
            ngx.shared.free_waf_drop_ip:set(ip,2,60) -- retry counter, not yet a ban
            local view=get_active_bans_runtime()
            assert(#view.rows==2)
            local active,disabled=0,0
            for _,row in ipairs(view.rows) do
                if row.source=='cc' then
                    assert(row.site=='a.example' and row.scope=='site')
                    assert(row.expires_at==1060 and row.enforcement=='active')
                    active=active+1
                elseif row.source=='legacy' then
                    assert(row.enforcement=='disabled'); disabled=disabled+1
                end
            end
            assert(active==1 and disabled==1)
            assert(ngx.shared.free_waf_drop_ip:get(key)==1)
            assert(ngx.shared.free_waf_drop_ip:get(ip)==2)
        ''')

    def test_corrupt_manual_snapshot_keeps_last_good_bytes_but_disables_enforcement(self):
        source = self.source
        for name in ('manual_site_ban_load', 'manual_site_ban_guard'):
            found = re.search(r'(?m)^function ' + name + r'\(.*?\nend', source, re.S)
            self.assertIsNotNone(found)
            self.lua.execute(found.group(0))
        self.lua.execute('''
            manual_site_ban_state={valid=true,policy_signature='old',
                snapshot={revision=string.rep('a',32),entries={}},
                by_site={['a.example']={['192.0.2.1']={
                    started_at=900,expires_at=1100}}}}
            manual_site_ban_read=function() return 'broken','invalid_snapshot' end
            manual_site_ban_decode=function() return nil,'invalid_snapshot' end
            assert(manual_site_ban_load(string.rep('b',32))==false)
            assert(not manual_site_ban_state.valid and manual_site_ban_state.snapshot.revision==string.rep('a',32))
            assert(next(manual_site_ban_state.by_site)==nil)
            assert(manual_site_ban_state.unavailable==true)
            server_name='a.example'; ip='192.0.2.1'
            assert(manual_site_ban_guard(true)==false)
        ''')

    def test_corrupt_repeat_snapshot_retains_only_diagnostic_revision_and_limits_retries(self):
        found = re.search(r'(?m)^function repeat_ban_snapshot\(.*?\nend', self.source, re.S)
        self.assertIsNotNone(found)
        self.lua.execute(found.group(0))
        self.lua.execute('''
            ngx.time=function() return now end
            repeat_ban_cache={checked_at=0,stale=false,
                snapshot={revision='old',bans={}},by_site={}}
            local reads=0
            repeat_ban_read_body=function() reads=reads+1; return 'broken','invalid_snapshot' end
            repeat_ban_decode_snapshot=function() return nil,'invalid_snapshot' end
            local snapshot,err=repeat_ban_snapshot(true)
            assert(snapshot==nil and err=='invalid_snapshot')
            assert(repeat_ban_cache.stale and repeat_ban_cache.last_good_revision=='old')
            assert(not repeat_ban_cache.snapshot and not repeat_ban_cache.by_site)
            for _=1,100 do assert(not repeat_ban_snapshot(false)) end
            assert(reads==1)
            repeat_ban_decode_snapshot=function() return {revision='new',bans={}} end
            now=now+10
            assert(repeat_ban_snapshot(false).revision=='new')
            assert(not repeat_ban_cache.stale and not repeat_ban_cache.last_good_revision)
            assert(reads==2)
        ''')

    def test_stale_repeat_snapshot_is_never_used_for_enforcement_or_listing(self):
        source = self.source
        for name in ('is_runtime_ban_ip', 'endpoint_normalize_ip', 'repeat_ban_policy',
                     'repeat_ban_guard', 'repeat_ban_rows'):
            found = re.search(r'(?m)^function ' + name + r'\(.*?\nend', source, re.S)
            self.assertIsNotNone(found, name + ' runtime function missing')
            self.lua.execute(found.group(0))
        self.lua.execute('''
            site_config['a.example'].repeat_ban_policy={enabled=true,window_seconds=86400,
                tiers={{threshold=2,ban_seconds=604800}}}
            server_name='a.example'; ip='192.0.2.1'; other_html='fixture'
            repeat_ban_warning=function() end
            repeat_ban_cache={stale=true, snapshot={revision=string.rep('a',32),bans={
                {site='a.example',ip=ip,started_at=900,expires_at=1100}}},
                by_site={['a.example']={[ip]={expires_at=1100}}}}
            repeat_ban_snapshot=function() return repeat_ban_cache.snapshot,'invalid_snapshot' end
            assert(repeat_ban_guard(true)==false)
            local rows,err=repeat_ban_rows('a.example')
            assert(rows==nil and err=='invalid_snapshot')
        ''')

    def test_ttl_unknown_disabled_site_and_expiry_are_honest(self):
        self.load()
        self.lua.execute('''
            ngx.shared.free_waf_drop_ip:set(cc_state_key('ban','a.example',ip),1)
            site_config['a.example'].open=false
            local row=get_active_bans_runtime().rows[1]
            assert(row.enforcement=='disabled' and row.expires_at==nil)
            site_config['a.example'].open=true
            ngx.shared.free_waf_drop_ip.ttl=function() error('unsupported') end
            row=get_active_bans_runtime().rows[1]
            assert(row.enforcement=='active' and row.expires_at==nil)
            ngx.shared.free_waf_drop_ip:set(cc_state_key('ban','b.example',ip),1,1)
            now=1002
            assert(#get_active_bans_runtime().rows==1)
        ''')

    def test_registration_shared_scope_is_not_claimed_site_only_or_removable(self):
        self.load()
        self.lua.execute('''
            for _,site in ipairs({'a.example','b.example'}) do
                site_config[site].registration_guard={open=true,scope='shared'}
            end
            ngx.shared.free_waf:set(registration_guard_state_key('ban','shared',ip),1,60)
            local view=get_active_bans_runtime()
            assert(#view.rows==1)
            assert(view.rows[1].site=='' and view.rows[1].scope=='global')
            assert(view.rows[1].enforcement=='unknown' and not view.rows[1].removable)
            assert(view.coverage.partial)
        ''')

    def test_remove_checks_revision_and_only_deletes_one_key_without_counters(self):
        self.load()
        self.lua.execute('''
            local a=cc_state_key('ban','a.example',ip)
            local b=cc_state_key('ban','b.example',ip)
            ngx.shared.free_waf_drop_ip:set(a,1,60); ngx.shared.free_waf_drop_ip:set(b,1,60)
            local row=get_active_bans_runtime().rows[1]
            uri_request_args={id=row.runtime_id,revision='stale'}
            assert(remove_active_ban_runtime().status==false)
            assert(ngx.shared.free_waf_drop_ip:get(a)==1 and ngx.shared.free_waf_drop_ip:get(b)==1)
            uri_request_args.revision=row.runtime_revision
            assert(remove_active_ban_runtime().status==true)
            assert(#get_active_bans_runtime().rows==1)
            assert(ngx.shared.free_waf_drop_ip:get(a) or ngx.shared.free_waf_drop_ip:get(b))
            ngx.req.get_method=function() return 'GET' end
            assert(remove_active_ban_runtime().status==false)
        ''')

    def test_management_routes_require_dedicated_host_and_authentication(self):
        self.load()
        route = re.search(r'(?m)^function min_route\(.*?\nend', self.source, re.S).group(0)
        self.lua.execute(route)
        self.lua.execute('''
            ngx.var.remote_addr='127.0.0.1'
            ngx.exit=function(code) return code end
            ngx.header={}
            management_authorized=function() return false end
            local called=false
            clean_btwaf_drop_ip=function() called=true end
            return_message=function() return 200 end
            uri='/clean_btwaf_drop_ip'
            ngx.var.server_name='a.example'
            assert(min_route()==false and not called, 'ordinary vhost must never execute cleanup')
            ngx.var.server_name='gpt-firewall-health.invalid'
            for _,path in ipairs({'/get_active_bans_runtime','/remove_active_ban_runtime',
                '/get_manual_site_bans','/get_btwaf_drop_ip','/remove_btwaf_drop_ip',
                '/clean_btwaf_drop_ip','/remove_repeat_ban','/remove_permanent_ban_ip',
                '/get_permanent_ban_ips'}) do
                uri=path
                assert(min_route()==404 and not called, path)
            end
            management_authorized=function() return true end
            uri='/clean_btwaf_drop_ip'
            ngx.req.get_method=function() return 'GET' end
            assert(min_route()==404 and not called)
            ngx.req.get_method=function() return 'POST' end
            assert(min_route()==200 and called)
        ''')

    def test_management_proof_binds_method_target_and_one_mutation(self):
        match = re.search(r'(?m)^function management_authorized\(.*?\nend', self.source, re.S)
        self.assertIsNotNone(match)
        self.lua.execute(match.group(0))
        self.lua.execute('''
            management_key=string.rep('a',64)
            uri='/remove_repeat_ban'
            ngx.var.request_uri=uri..'?site=a.example'
            local nonce=string.rep('b',32)
            local signature=string.rep('x',28)
            ngx.hmac_sha1=function(key,body)
                assert(key==management_key)
                if body=='1000:'..nonce..'\\nPOST\\n/remove_repeat_ban?site=a.example' then
                    return signature
                end
                return string.rep('y',28)
            end
            ngx.encode_base64=function(value) return value end
            request_header={}
            assert(not management_authorized('POST'))
            request_header['x-gpt-firewall-auth']='1000:'..nonce..':'..signature
            assert(not management_authorized('GET'))
            ngx.var.request_uri=uri..'?site=b.example'
            assert(not management_authorized('POST'))
            ngx.var.request_uri=uri..'?site=a.example'
            assert(management_authorized('POST'))
            assert(not management_authorized('POST'))
            now=1100
            assert(not management_authorized('POST'))
            now=1000
            management_key=nil
            assert(not management_authorized('POST'))
        ''')

    def test_legacy_different_site_retry_thresholds_are_not_falsely_disabled(self):
        self.load()
        self.lua.execute('''
            site_config['a.example'].retry=1; site_config['b.example'].retry=6
            ngx.shared.free_waf_drop_ip:set(ip,2,60)
            assert(get_active_bans_runtime().rows[1].enforcement=='unknown')
        ''')

    def test_registration_aliases_are_not_misrepresented_as_one_site(self):
        self.load()
        self.lua.execute('''
            site_config['a.example'].registration_guard={open=true,scope='guard',aliases={'b.example'}}
            ngx.shared.free_waf:set(registration_guard_state_key('ban','guard',ip),1,60)
            local row=get_active_bans_runtime().rows[1]
            assert(row.enforcement=='unknown' and row.removable==false)
        ''')

    def test_whitelisted_and_cached_persistent_sources_are_observed_without_counter_writes(self):
        self.load()
        self.lua.execute('''
            ip_white_rules={{{192,0,2,1},{192,0,2,1}}}
            manual_site_ban_state.snapshot.entries={{site='a.example',ip=ip,started_at=900,expires_at=1100,reason='risk_advice'}}
            ip_black_rules={{{192,0,2,1},{192,0,2,1},1100},{{198,51,100,0},{198,51,100,255}}}
            local view=get_active_bans_runtime()
            assert(#view.rows==2 and view.coverage.range_entries==1)
            for _,row in ipairs(view.rows) do assert(row.enforcement=='disabled') end
        ''')

    def test_new_routes_are_not_available_on_ordinary_loopback_vhost(self):
        self.load()
        found = re.search(r'(?m)^function min_route\(.*?\nend', self.source, re.S)
        self.lua.execute(found.group(0))
        self.lua.execute('''
            ngx.var.remote_addr='127.0.0.1'; ngx.var.server_name='a.example'
            uri='/get_active_bans_runtime'
            ban_management_response=function() error('must require dedicated listener host') end
            assert(min_route()==false)
        ''')

    def test_unknown_default_vhost_prevents_global_false_disabled_claim(self):
        self.load()
        self.lua.execute('''
            site_config['a.example'].open=false; site_config['b.example'].open=false
            ip_black_rules={{{192,0,2,1},{192,0,2,1},1100}}
            assert(get_active_bans_runtime().rows[1].enforcement=='unknown')
        ''')

    def test_legacy_retry_also_accounts_for_default_vhost_threshold(self):
        self.load()
        self.lua.execute('''
            config.retry=1
            site_config['a.example'].retry=6; site_config['b.example'].retry=6
            ngx.shared.free_waf_drop_ip:set(ip,2,60)
            assert(get_active_bans_runtime().rows[1].enforcement=='unknown')
        ''')

    def test_unavailable_ttl_cannot_offer_stale_unsafe_removal(self):
        self.load()
        self.lua.execute('''
            ngx.shared.free_waf_drop_ip:set(cc_state_key('ban','a.example',ip),1,60)
            ngx.shared.free_waf_drop_ip.ttl=function() error('unsupported') end
            local row=get_active_bans_runtime().rows[1]
            assert(row.enforcement=='active' and row.removable==false and row.expires_at==nil)
        ''')

    def test_full_lua_source_compiles(self):
        compiled = self.lua.eval('loadstring')(self.source)
        self.assertTrue(callable(compiled), str(compiled))


if __name__ == '__main__':
    unittest.main()
