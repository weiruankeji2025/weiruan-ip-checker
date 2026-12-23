/* node test.js — weiruan-ip-checker 单元测试（无依赖） */
'use strict';
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const C = require('./core.js');
let n = 0;
function eq(a, b, msg) { assert.deepStrictEqual(a, b, msg); n++; }
function ok(v, msg) { assert.ok(v, msg); n++; }

// IP 校验
eq(C.isIPv4('8.8.8.8'), true); eq(C.isIPv4('256.1.1.1'), false);
eq(C.isIPv4('01.2.3.4'), false, '前导零拒绝'); eq(C.isIPv4('1.2.3'), false);
eq(C.isIPv6('2001:db8::1'), true); eq(C.isIPv6('::1'), true);
eq(C.isIPv6('fe80::1ff:fe23:4567'), true); eq(C.isIPv6('1:2:3:4:5:6:7:8'), true);
eq(C.isIPv6('1:2:3'), false); eq(C.isIPv6('gggg::1'), false); eq(C.isIPv6('1::2::3'), false);
eq(C.ipVersion('8.8.4.4'), 4); eq(C.ipVersion('::1'), 6); eq(C.ipVersion('abc'), 0);

// 分类
eq(C.classifyIP('8.8.8.8'), 'public');
eq(C.classifyIP('192.168.1.1'), 'private'); eq(C.classifyIP('10.0.0.5'), 'private');
eq(C.classifyIP('172.16.0.1'), 'private'); eq(C.classifyIP('172.32.0.1'), 'public');
eq(C.classifyIP('127.0.0.1'), 'loopback'); eq(C.classifyIP('169.254.1.1'), 'link-local');
eq(C.classifyIP('100.64.1.1'), 'cgnat'); eq(C.classifyIP('224.0.0.1'), 'multicast');
eq(C.classifyIP('203.0.113.9'), 'reserved'); eq(C.classifyIP('::1'), 'loopback');
eq(C.classifyIP('fd00::1'), 'private'); eq(C.classifyIP('fe80::1'), 'link-local');
eq(C.classifyIP('nope'), 'invalid');

// 打码
eq(C.maskIP('203.0.113.45'), '203.0.*.*');
eq(C.maskIP('2001:db8:1234::1'), '2001:db8:****');

// 接口形状归一化：ipwho.is / ipapi.co / ip-api
const a = C.normalizeIpInfo({ ip: '8.8.8.8', country: 'United States', country_code: 'US',
  region: 'California', city: 'Mountain View',
  connection: { asn: 15169, isp: 'Google LLC', org: 'Google' },
  timezone: { id: 'America/Los_Angeles' }, security: { proxy: false, vpn: false, tor: false } });
eq(a.asn, 'AS15169'); eq(a.countryCode, 'US'); eq(a.timezone, 'America/Los_Angeles');
eq(a.signals, { proxy: false, vpn: false, tor: false, hosting: false });
const b = C.normalizeIpInfo({ ip: '1.2.3.4', country_name: 'Japan', country_code: 'JP',
  region: 'Tokyo', city: 'Tokyo', org: 'Example', asn: 'AS12345', timezone: 'Asia/Tokyo' });
eq(b.country, 'Japan'); eq(b.asn, 'AS12345');
const c = C.normalizeIpInfo({ query: '5.6.7.8', country: 'Germany', countryCode: 'DE',
  regionName: 'Berlin', city: 'Berlin', isp: 'Hetzner', as: 'AS24940 Hetzner',
  proxy: false, hosting: true });
eq(c.signals.hosting, true); eq(c.asn, 'AS24940');
eq(C.normalizeIpInfo({ ip: 'bad' }), null); eq(C.normalizeIpInfo(null), null);

// 风险评分
eq(C.riskScore({}).score, 0); eq(C.riskScore({}).level, '低');
eq(C.riskScore({ hosting: true }).score, 15);
eq(C.riskScore({ vpn: true, hosting: true }).score, 40);
eq(C.riskScore({ vpn: true, hosting: true }).level, '中');
eq(C.riskScore({ tor: true, proxy: true, abuseScore: 100 }).score, 100, '封顶100');
eq(C.riskScore({ tor: true, proxy: true }).level, '极高');
ok(C.riskScore({ proxy: true }).reasons[0].includes('公开代理'), '理由逐项列出');

// 解锁汇总
const sum = C.summarizeUnlock({ netflix: 'full', disney: 'partial', chatgpt: 'blocked', claude: 'full', bogus: 'full' });
eq(sum.total, 9); eq(sum.tested, 4); eq(sum.full, 2); eq(sum.partial, 1); eq(sum.blocked, 1);
eq(sum.score, 63); eq(sum.grade, '一般');
eq(sum.byKind.ai.full, 1); eq(sum.byKind.stream.partial, 1);
eq(C.summarizeUnlock({}).grade, '未测');
eq(C.summarizeUnlock({ netflix:'full',disney:'full',youtube:'full',spotify:'full',hbo:'full',chatgpt:'full',claude:'full',gemini:'full',copilot:'full' }).grade, '优秀');

// 报告（默认打码）
const report = C.buildReport(a, C.riskScore(a.signals), { netflix: 'full' });
ok(report.includes('8.8.*.*') && !report.includes('8.8.8.8'), '报告默认打码');
ok(report.includes('Netflix：✅ 完整解锁'), '报告含解锁');
ok(C.buildReport(a, null, null, { showFullIp: true }).includes('8.8.8.8'), '可选完整IP');

// 前端 id 交叉检查 + 脚本元数据
const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
for (const m of app.matchAll(/\$\('([A-Za-z]+)'\)/g)) {
  ok(html.includes('id="' + m[1] + '"') || app.includes('id="' + m[1] + '"'),
    'index.html/app.js 缺 id=' + m[1]);
}
const user = fs.readFileSync(path.join(__dirname, 'weiruan-ip-checker.user.js'), 'utf8');
ok(user.includes('GM_registerMenuCommand'), 'userscript 菜单命令');
ok(user.includes('@license      GPL-3.0-or-later'), 'userscript license');
ok(fs.readFileSync(path.join(__dirname, 'LICENSE'), 'utf8').includes('GNU GENERAL PUBLIC LICENSE'));
ok(fs.existsSync(path.join(__dirname, 'README.md')), 'README 存在');

console.log('weiruan-ip-checker: ' + n + ' assertions passed');

