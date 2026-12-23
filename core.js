/* weiruan-ip-checker core — pure logic, no DOM. UMD: browser global WRIP / Node require.
 * 威软科技 weiruan.org · GPL-3.0
 * 风险评分为基于公开信号（代理/VPN/Tor/机房/滥用分）的启发式估算，不是任何厂商的官方判定；
 * 流媒体/AI 解锁以用户在对应站点实测记录为准，本工具不绕过地区限制。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.WRIP = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function isIPv4(ip) {
    var parts = String(ip || '').trim().split('.');
    if (parts.length !== 4) return false;
    return parts.every(function (p) {
      return /^\d{1,3}$/.test(p) && Number(p) <= 255 &&
        (p === '0' || p[0] !== '0'); // 拒绝前导零的歧义写法
    });
  }
  function isIPv6(ip) {
    var s = String(ip || '').trim();
    if (!s || s.indexOf(':') === -1) return false;
    if ((s.match(/::/g) || []).length > 1) return false;
    var hasV4Tail = /\d+\.\d+\.\d+\.\d+$/.test(s);
    if (hasV4Tail && !isIPv4(s.split(':').pop())) return false;
    var groups = s.split(':');
    var valid = groups.every(function (g) {
      return g === '' || /^[0-9a-fA-F]{1,4}$/.test(g) || /\d+\.\d+\.\d+\.\d+$/.test(g);
    });
    if (!valid) return false;
    var filled = groups.filter(function (g) { return g !== ''; }).length + (hasV4Tail ? 1 : 0);
    return s.indexOf('::') !== -1 ? filled <= 7 : filled === 8;
  }
  function ipVersion(ip) {
    if (isIPv4(ip)) return 4;
    if (isIPv6(ip)) return 6;
    return 0;
  }

  /** 地址分类：public / private / loopback / link-local / cgnat / reserved / multicast / invalid */
  function classifyIP(ip) {
    var s = String(ip || '').trim();
    if (isIPv4(s)) {
      var o = s.split('.').map(Number);
      if (o[0] === 127) return 'loopback';
      if (o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
          (o[0] === 192 && o[1] === 168)) return 'private';
      if (o[0] === 169 && o[1] === 254) return 'link-local';
      if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return 'cgnat';
      if (o[0] >= 224 && o[0] <= 239) return 'multicast';
      if (o[0] === 0 || o[0] >= 240 || (o[0] === 192 && o[1] === 0 && o[2] === 2) ||
          (o[0] === 198 && o[1] === 51 && o[2] === 100) ||
          (o[0] === 203 && o[1] === 0 && o[2] === 113) ||
          (o[0] === 198 && (o[1] === 18 || o[1] === 19))) return 'reserved';
      return 'public';
    }
    if (isIPv6(s)) {
      var low = s.toLowerCase();
      if (low === '::1') return 'loopback';
      if (/^fe[89ab]/.test(low)) return 'link-local';
      if (/^f[cd]/.test(low)) return 'private';
      if (/^ff/.test(low)) return 'multicast';
      if (low === '::' || /^2001:db8:/.test(low)) return 'reserved';
      return 'public';
    }
    return 'invalid';
  }

  /** 分享报告时打码：203.0.113.45 → 203.0.*.* ；IPv6 保留前两组 */
  function maskIP(ip) {
    var s = String(ip || '').trim();
    if (isIPv4(s)) { var o = s.split('.'); return o[0] + '.' + o[1] + '.*.*'; }
    if (isIPv6(s)) {
      var g = s.split(':').filter(function (x) { return x !== ''; });
      return (g[0] || '') + ':' + (g[1] || '') + ':****';
    }
    return s;
  }

  /**
   * 归一化各公开 IP 接口的返回形状（ipapi.co / ipwho.is / ip-api.com / ipinfo.io）。
   * 返回 {ip,version,country,countryCode,region,city,isp,org,asn,timezone,signals:{proxy,vpn,tor,hosting}}
   */
  function normalizeIpInfo(data) {
    if (!data || typeof data !== 'object') return null;
    var ip = data.ip || data.query || '';
    if (!ipVersion(ip)) return null;
    var sec = data.security || {};
    var asnRaw = data.asn || data.as || (data.connection && data.connection.asn) || '';
    var asn = '';
    if (typeof asnRaw === 'object') asn = asnRaw.asn ? 'AS' + asnRaw.asn : '';
    else if (/^\d+$/.test(String(asnRaw).trim())) asn = 'AS' + String(asnRaw).trim();
    else asn = String(asnRaw).match(/AS\d+/i) ? String(asnRaw).match(/AS\d+/i)[0].toUpperCase() : '';
    return {
      ip: String(ip),
      version: ipVersion(ip),
      class: classifyIP(ip),
      country: String(data.country_name || data.country || ''),
      countryCode: String(data.country_code || data.countryCode || '').toUpperCase(),
      region: String(data.region || data.regionName || ''),
      city: String(data.city || ''),
      isp: String(data.isp || (data.connection && data.connection.isp) || ''),
      org: String(data.org || (data.connection && data.connection.org) || data.organization || ''),
      asn: asn,
      timezone: String((data.timezone && data.timezone.id) || data.timezone || ''),
      signals: {
        proxy: !!(data.proxy || sec.proxy),
        vpn: !!(data.vpn || sec.vpn),
        tor: !!(data.tor || sec.tor),
        hosting: !!(data.hosting || sec.hosting ||
          (data.connection && data.connection.type === 'hosting'))
      }
    };
  }

  /**
   * 风险评分（0–100，越高越危险）：启发式加权，附逐项理由。
   * signals: {proxy,vpn,tor,hosting,abuseScore(0-100),recentAbuse(bool),bot(bool),class}
   * 返回 {score, level: '低'|'中'|'高'|'极高', reasons:[...]}
   */
  function riskScore(signals) {
    var s = signals || {};
    var score = 0, reasons = [];
    function add(points, why) { score += points; reasons.push(why + ' +' + points); }
    if (s.tor) add(45, 'Tor 出口节点');
    if (s.proxy) add(30, '公开代理');
    if (s.vpn) add(25, 'VPN 节点');
    if (s.hosting) add(15, '机房/托管 IP（非住宅宽带）');
    if (s.bot) add(20, '疑似机器人流量');
    if (s.recentAbuse) add(15, '近期有滥用记录');
    var abuse = Number(s.abuseScore);
    if (isFinite(abuse) && abuse > 0) {
      var pts = Math.round(Math.min(100, abuse) * 0.3);
      if (pts > 0) add(pts, '滥用置信分 ' + Math.min(100, abuse));
    }
    if (s.class && s.class !== 'public') add(0, '非公网地址（' + s.class + '），评分仅供参考');
    score = Math.max(0, Math.min(100, score));
    var level = score >= 70 ? '极高' : score >= 45 ? '高' : score >= 20 ? '中' : '低';
    if (!reasons.length) reasons.push('未检出代理/VPN/Tor/机房等风险信号');
    return { score: score, level: level, reasons: reasons };
  }

  /* 流媒体 / AI 服务清单（实测入口为各服务官网，本工具只记录结果） */
  var SERVICES = [
    { id: 'netflix', name: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/' },
    { id: 'disney', name: 'Disney+', kind: 'stream', url: 'https://www.disneyplus.com/' },
    { id: 'youtube', name: 'YouTube Premium', kind: 'stream', url: 'https://www.youtube.com/premium' },
    { id: 'spotify', name: 'Spotify', kind: 'stream', url: 'https://www.spotify.com/' },
    { id: 'hbo', name: 'Max (HBO)', kind: 'stream', url: 'https://www.max.com/' },
    { id: 'chatgpt', name: 'ChatGPT', kind: 'ai', url: 'https://chatgpt.com/' },
    { id: 'claude', name: 'Claude', kind: 'ai', url: 'https://claude.ai/' },
    { id: 'gemini', name: 'Gemini', kind: 'ai', url: 'https://gemini.google.com/' },
    { id: 'copilot', name: 'Copilot', kind: 'ai', url: 'https://copilot.microsoft.com/' }
  ];
  var UNLOCK_STATES = ['full', 'partial', 'blocked', 'unknown'];
  var UNLOCK_LABELS = { full: '✅ 完整解锁', partial: '🟡 部分/仅自制', blocked: '❌ 未解锁', unknown: '⬜ 未测' };

  /**
   * 汇总解锁结果：results = {netflix:'full', chatgpt:'blocked', ...}
   * 返回 {total,tested,full,partial,blocked,unknown,score(0-100),grade,byKind}
   */
  function summarizeUnlock(results) {
    var r = results || {};
    var sum = { total: SERVICES.length, tested: 0, full: 0, partial: 0, blocked: 0, unknown: 0 };
    var byKind = { stream: { full: 0, partial: 0, blocked: 0, unknown: 0 },
                   ai: { full: 0, partial: 0, blocked: 0, unknown: 0 } };
    SERVICES.forEach(function (svc) {
      var st = UNLOCK_STATES.indexOf(r[svc.id]) !== -1 ? r[svc.id] : 'unknown';
      sum[st]++; byKind[svc.kind][st]++;
      if (st !== 'unknown') sum.tested++;
    });
    sum.score = sum.tested
      ? Math.round((sum.full + sum.partial * 0.5) / sum.tested * 100) : 0;
    sum.grade = !sum.tested ? '未测'
      : sum.score >= 90 ? '优秀' : sum.score >= 70 ? '良好'
      : sum.score >= 40 ? '一般' : '较差';
    sum.byKind = byKind;
    return sum;
  }

  /** 生成可分享的 Markdown 检测报告（IP 默认打码） */
  function buildReport(info, risk, unlockResults, opts) {
    opts = opts || {};
    var lines = ['# IP 检测报告', ''];
    if (info) {
      lines.push('- IP：`' + (opts.showFullIp ? info.ip : maskIP(info.ip)) +
        '`（IPv' + info.version + ' · ' + info.class + '）');
      if (info.country) lines.push('- 地区：' + info.country +
        (info.region ? ' ' + info.region : '') + (info.city ? ' ' + info.city : '') +
        (info.countryCode ? '（' + info.countryCode + '）' : ''));
      if (info.isp || info.org) lines.push('- ISP/组织：' + (info.isp || info.org) +
        (info.asn ? ' · ' + info.asn : ''));
      if (info.timezone) lines.push('- 时区：' + info.timezone);
    }
    if (risk) {
      lines.push('', '## 风险评分：' + risk.score + '/100（' + risk.level + '）');
      risk.reasons.forEach(function (r) { lines.push('- ' + r); });
    }
    if (unlockResults) {
      var sum = summarizeUnlock(unlockResults);
      lines.push('', '## 流媒体 / AI 解锁：' + sum.grade +
        '（已测 ' + sum.tested + '/' + sum.total + '，得分 ' + sum.score + '）');
      SERVICES.forEach(function (svc) {
        var st = UNLOCK_STATES.indexOf(unlockResults[svc.id]) !== -1
          ? unlockResults[svc.id] : 'unknown';
        lines.push('- ' + svc.name + '：' + UNLOCK_LABELS[st]);
      });
    }
    lines.push('', '---', '威软科技 weiruan.org · 风险分为启发式估算，解锁以实测为准');
    return lines.join('\n') + '\n';
  }

  return {
    isIPv4: isIPv4,
    isIPv6: isIPv6,
    ipVersion: ipVersion,
    classifyIP: classifyIP,
    maskIP: maskIP,
    normalizeIpInfo: normalizeIpInfo,
    riskScore: riskScore,
    SERVICES: SERVICES,
    UNLOCK_STATES: UNLOCK_STATES,
    UNLOCK_LABELS: UNLOCK_LABELS,
    summarizeUnlock: summarizeUnlock,
    buildReport: buildReport
  };
});
