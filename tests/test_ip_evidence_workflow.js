'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const {harness, html} = require('./test_statistics_v011');

const ip = '192.0.2.19', site = 'shop.example', other = 'help.example';
const entry = (extra = {}) => ({ip, sites:[site], types:{cc:4}, count:4, last_time:'2026-01-01 12:00:00', location:'', ...extra});
const evidence = (scope = '', rows = [entry()]) => ({view:'evidence', site:scope, rows, coverage:{partial:false}, site_options:[site,other]});
const draftContext = {status:true,config_revision:'a'.repeat(64),sites:[site,other]};
const live = {status:true, summary:{active_ips:1, unknown_entries:0}, coverage:{partial:false},
  rows:[{ip,site,scope:'site',source:'cc',enforcement:'active'}]};
function opened(scope = '', rows = [entry()]) {
  const h = harness(); h.$('#ipstats_days').val('3'); h.navigate('ipstats');
  h.of('get_ip_stats').at(-1).resolve(evidence('', rows));
  if (scope) {h.$('#ipstats_site_filter').val(scope); h.fire('#ipstats_site_filter','change'); h.of('get_ip_stats').at(-1).resolve(evidence(scope,rows));}
  return h;
}
function action(h, name, buttonHtml = h.$('#ipstats_tbody').html()) {
  const button = [...buttonHtml.matchAll(/<button\b[^>]*>/g)].map(x=>x[0]).find(tag=>tag.includes(`data-action="${name}"`));
  assert.ok(button, 'visible IP row must offer ' + name);
  h.fire('.ip-evidence-action','click',Object.fromEntries([...button.matchAll(/\b(data-[\w-]+)="([^"]*)"/g)].map(m=>[m[1],m[2]])));
}
test('IP ranking changes scope on the server, never reuses global rows and sorts without reading', () => {
  const h=opened(), old=h.of('get_ip_stats').at(-1);
  assert.equal(old.options.data.view,'evidence');
  h.$('#ipstats_site_filter').val(site); h.fire('#ipstats_site_filter','change');
  const scoped=h.of('get_ip_stats').at(-1); assert.notEqual(scoped,old);
  assert.equal(scoped.options.data.siteName,site);
  assert.doesNotMatch(h.$('#ipstats_tbody').html(),/192\.0\.2\.19/);
  scoped.resolve(evidence(site,[entry({location:'L<&>',types:{'test<&>':4}})]));
  old.options.success(evidence('',[entry({location:'obsolete'})]));
  const reads=h.requests.length; h.fire('#ipstats_sort_count');
  assert.equal(h.requests.length,reads);
  assert.match(h.$('#ipstats_tbody').html(), /L&lt;&amp;&gt;/);
  assert.match(h.$('#ipstats_tbody').html(), /test&lt;&amp;&gt;/);
  assert.doesNotMatch(h.$('#ipstats_tbody').html(), /obsolete|<test/);
  assert.equal(h.$('#ipstats_site_filter').val(),site);
});
test('ranking exposes native sort buttons and announces the selected order without a new request', () => {
  for(const key of ['count','time'])
    assert.match(html,new RegExp('<button\\b[^>]*\\bid="ipstats_sort_'+key+'"'));
  const h=opened(), reads=h.requests.length;
  assert.equal(h.$('#ipstats_count_heading').attr('aria-sort'),'descending');
  h.fire('#ipstats_sort_time');
  assert.equal(h.$('#ipstats_count_heading').attr('aria-sort'),'none');
  assert.equal(h.$('#ipstats_time_heading').attr('aria-sort'),'descending');
  h.fire('#ipstats_sort_time');
  assert.equal(h.$('#ipstats_time_heading').attr('aria-sort'),'ascending');
  assert.equal(h.requests.length,reads);
});
test('a scoped request rejects an unscoped or mismatched result and keeps scope for retry', () => {
  for(const bad of [[entry()], evidence(other), {...evidence(site),rows:[entry({sites:[other]})]}]) {
    const h=opened();
    h.$('#ipstats_site_filter').val(site); h.fire('#ipstats_site_filter','change');
    h.of('get_ip_stats').at(-1).resolve(bad);
    assert.match(h.$('#ipstats_summary').text(),/范围|站点/);
    assert.doesNotMatch(h.$('#ipstats_tbody').html(),/192\.0\.2\.19|data-action=/);
    h.fire('#ipstats_refresh'); assert.equal(h.of('get_ip_stats').at(-1).options.data.siteName,site);
  }
});
test('event shortcut performs one bounded read for the selected IP, site and time', () => {
  const h=opened(site);
  for(const key of ['type','uri','keyword']) h.$('#report_search_'+key).val('previous');
  const before=h.requests.length; action(h,'events');
  assert.deepEqual(h.requests.slice(before).map(r=>r.method),['get_report_search']);
  const q=h.of('get_report_search').at(-1).options.data;
  assert.deepEqual([q.ip,q.siteName,q.days,q.p,q.limit,q.ruleType,q.uri,q.keyword],[ip,site,'3',1,50,'','','']);
});
test('canonical IP event matching survives pagination but not a manual change of IP', () => {
  const addr='2001:db8::3', h=opened(site,[entry({ip:addr})]); action(h,'events');
  const initial=h.of('get_report_search').at(-1); assert.equal(initial.options.data.ip_match,'canonical');
  initial.resolve({rows:[{ip:addr}],total:51,has_more:true,coverage:{partial:true},p:1,limit:50});
  h.fire('#report_search_next'); assert.equal(h.of('get_report_search').at(-1).options.data.ip_match,'canonical');
  h.$('#report_search_ip').val('192.0.2.1'); h.fire('#report_search_refresh');
  assert.equal(h.of('get_report_search').at(-1).options.data.ip_match,undefined);
});
test('partial site list and capped rankings are independently labelled and malformed IPs offer no shortcuts', () => {
  const h=opened(); h.fire('#ipstats_refresh');
  h.of('get_ip_stats').at(-1).resolve({...evidence(),coverage:{partial:true,site_options_partial:true,rows_limited:true,invalid_lines:2}});
  assert.match(h.$('#ipstats_summary').text(),/站点列表可能不完整/);
  assert.match(h.$('#ipstats_summary').text(),/仅列前 50/);
  assert.match(h.$('#ipstats_summary').text(),/2 行/);
  for(const bad of ['', 'not an IP']){
    h.fire('#ipstats_refresh'); h.of('get_ip_stats').at(-1).resolve(evidence('',[entry({ip:bad})]));
    assert.doesNotMatch(h.$('#ipstats_tbody').html(),/data-action=/);
  }
});
test('current-state shortcut requests the filtered IP once and allows looking across sites with the same IP', () => {
  const h=opened(site), before=h.requests.length; action(h,'current');
  assert.equal(h.waf._active_page,'history');
  assert.deepEqual(h.requests.slice(before).map(r=>r.method),['get_active_bans']);
  const q=h.of('get_active_bans').at(-1).options.data;
  assert.deepEqual([q.ip,q.site,q.state],[ip,site,'all']);
  h.fire('#ban-current-all-sites'); const all=h.of('get_active_bans').at(-1).options.data;
  assert.deepEqual([all.ip,all.site,all.state],[ip,undefined,'all']);
});
test('all-site reads never inherit the single historical site and keep the applied IP', () => {
  let h=opened(); action(h,'current');
  assert.equal(h.of('get_active_bans').at(-1).options.data.site,undefined);
  h=opened(site); action(h,'current'); h.$('#ban-current-ip').val('');
  h.fire('#ban-current-all-sites');
  assert.equal(h.of('get_active_bans').at(-1).options.data.ip,ip);
});
test('mapped evidence keeps its log identity but confirms and submits the effective address', () => {
  const mapped='::ffff:c000:213', h=opened(site,[entry({ip:mapped,enforcement_ip:ip})]);
  action(h,'events');assert.equal(h.of('get_report_search').at(-1).options.data.ip,mapped);
  action(h,'ban');h.of('get_quick_ban_context').at(-1).resolve(draftContext);
  h.fire('#ban-quick-submit');
  assert.match(h.confirms.at(-1).message,/192\.0\.2\.19/);
  h.confirms.at(-1).yes(1);
  assert.equal(h.of('add_quick_ban').at(-1).options.data.ip,ip);
});
test('retired sites cannot reach a confirmation, even when manually typed back into a draft', () => {
  const h=opened(site); action(h,'ban');
  h.of('get_quick_ban_context').at(-1).resolve({...draftContext,sites:[other]});
  assert.equal(h.$('#ban-quick-site').val(),'');
  h.$('#ban-quick-site').val(site); h.fire('#ban-quick-submit'); assert.equal(h.confirms.length,0);
});
test('event scope label follows the current search rather than the original shortcut', () => {
  const h=opened(site); action(h,'events');
  h.$('#report_search_ip').val('192.0.2.88');h.$('#report_search_site').val(other);h.fire('#report_search_refresh');
  assert.match(h.$('#report_scope_note').text(),/help\.example.*192\.0\.2\.88/);
});
test('unavailable history never becomes a zero or a claim about missing events', () => {
  for (const value of [0,1]) {
    const h=harness();h.of('get_overview_report').at(-1).reject();h.tick(1);
    h.of('get_active_bans').at(-1).resolve({...live,summary:{active_ips:value},rows:value?live.rows:[]});
    const table=h.$('#overview_blocked_ip_table').html();
    assert.equal(h.$('#overview_active_bans').text(),String(value));
    if(value)assert.match(table,/<td>--<\/td>/);
    else assert.match(table,/历史.*(?:未|不可|未知)/);
  }
});
test('an IP seen at several sites opens a site-only draft and cannot silently write globally', () => {
  const h=opened('',[entry({sites:[site,other]})]); action(h,'ban');
  assert.equal(h.$('#ban-quick-scope').val(),'site'); assert.equal(h.$('#ban-quick-site').val(),''); assert.equal(h.$('#ban-quick-ip').val(),ip);
  h.of('get_quick_ban_context').at(-1).resolve(draftContext);
  h.fire('#ban-quick-submit'); assert.equal(h.confirms.length,0);
  h.$('#ban-quick-site').val(site); h.fire('#ban-quick-submit'); assert.equal(h.confirms.length,1);
  assert.equal(h.of('add_quick_ban').length,0); h.confirms[0].yes(1);
  assert.equal(h.of('add_quick_ban').length,1); assert.equal(h.of('add_quick_ban')[0].options.data.siteName,site);
  assert.equal(h.of('add_permanent_ban').length,0);
});
test('IP row confirmation from an obsolete ranking cannot write against the new scope', () => {
  const h=opened(site); action(h,'ban');
  assert.equal(h.$('#ban-quick-site').val(),site);
  h.of('get_quick_ban_context').at(-1).resolve(draftContext);
  h.fire('#ban-quick-submit'); const ask=h.confirms.at(-1); assert.ok(ask);
  h.$('#ipstats_site_filter').val(other); h.fire('#ipstats_site_filter','change'); ask.yes(1);
  assert.equal(h.of('add_quick_ban').length,0);
});
test('retired report bulk and single write controls have no reachable legacy endpoint', () => {
  assert.doesNotMatch(html, /id="ipstats_ban_all"|method:\s*['"](?:add|remove)_permanent_ban['"]/);
});
test('opening a draft reads one configuration snapshot, never enumerates current bans; a malformed response blocks submission', () => {
  const h=opened(site), before=h.requests.length; action(h,'ban');
  assert.deepEqual(h.requests.slice(before).map(r=>r.method),['get_quick_ban_context']);
  h.of('get_quick_ban_context')[0].resolve({...draftContext, sites:'unknown'}); h.fire('#ban-quick-submit');
  assert.equal(h.$('#ban-quick-submit').prop('disabled'),true); assert.equal(h.confirms.length,0);
});
test('risk-site list deferred by the current-ban shortcut still loads when the optional section is opened', () => {
  const h=opened(site); action(h,'current'); assert.equal(h.of('get_risk_advice_sites').length,0);
  h.$('#ban-advice-section')[0].open=true; h.fire('#ban-advice-section','toggle');
  assert.equal(h.of('get_risk_advice_sites').length,1); assert.equal(h.of('get_risk_advice').length,0);
});
test('switching current-ban scope removes old rows, even when the new scope cannot be read', () => {
  const h=harness(); h.navigate('history');
  const result={...live,p:1,limit:20,total:1,summary:{active_ips:1,active_entries:1,unknown_entries:0,inactive_entries:0},
    rows:[{...live.rows[0], id:'first-row',removable:true}]};
  h.of('get_active_bans').at(-1).resolve(result); assert.match(h.$('#ban-current-rows').html(),/192\.0\.2\.19/);
  h.$('#ban-current-ip').val('192.0.2.31'); h.fire('#ban-current-search');
  h.of('get_active_bans').at(-1).reject(); assert.doesNotMatch(h.$('#ban-current-rows').html(),/192\.0\.2\.19|ban-remove-entry|正在读取/);
});
for(const [page, endpoint, count] of [['home','get_overview_report','overview_active_bans'],['ipstats','get_report_dashboard_summary','report_summary_bans']]) {
  test(page+' historical failure does not prevent or overwrite a live response', () => {
    const h=harness(); if(page!=='home') h.navigate(page);
    const history=h.of(endpoint).at(-1); assert.equal(history.options.data.history_only,'1');
    h.tick(1); assert.equal(h.of('get_active_bans').length,1);
    h.of('get_active_bans')[0].resolve(live); history.reject(); assert.equal(h.$('#'+count).text(),'1');
    if(page==='home') assert.match(h.$('#overview_blocked_ip_table').html(),/封禁中/);
    h.tick(100); assert.equal(h.of('get_active_bans').length,1);
  });
  test(page+' unavailable execution source is not displayed as zero and does not discard history', () => {
    const h=harness(); if(page!=='home') h.navigate(page);
    h.of(endpoint).at(-1).resolve({summary:{total_hits:8,total_protection:8},blocked_ips:[{ip,total_count:1}]}); h.tick(1);
    h.of('get_active_bans').at(-1).resolve({...live, rows:[], summary:{active_ips:0,unknown_entries:0},coverage:{partial:true,unavailable_sources:['runtime']}});
    assert.equal(h.$('#'+count).text(),'--');
    assert.equal(h.$(page==='home'?'#overview_total_protection':'#report_summary_hits').text(),'8');
    if(page==='home') assert.match(h.$('#overview_blocked_ip_table').html(),/历史记录/);
  });
}
