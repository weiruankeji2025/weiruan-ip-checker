// ==UserScript==
// @name         威软·IP检测（出口IP/风险/解锁速记）
// @namespace    https://weiruan.org
// @version      1.0.0
// @description  任意页面菜单一键检测当前出口 IP：归属、ISP、代理/VPN/Tor/机房信号、风险评分。威软科技 weiruan.org
// @author       威软科技
// @match        *://*/*
// @grant        GM_registerMenuCommand
// @grant        GM_xmlhttpRequest
// @connect      ipwho.is
// @connect      ipapi.co
// @license      GPL-3.0-or-later
// @run-at       document-idle
// ==/UserScript==
/* 默认不显示任何界面、不自动发请求；只有点油猴菜单「威软·检测当前 IP」时才查询公开接口。
   风险评分为启发式估算，不是厂商官方判定；不绕过任何地区限制。 */
(function () {
  'use strict';

  function riskScore(s) {
    var score = 0, reasons = [];
    function add(p, why) { score += p; reasons.push(why + ' +' + p); }
    if (s.tor) add(45, 'Tor 出口节点');
    if (s.proxy) add(30, '公开代理');
    if (s.vpn) add(25, 'VPN 节点');
    if (s.hosting) add(15, '机房/托管 IP');
    score = Math.max(0, Math.min(100, score));
    return {
      score: score,
      level: score >= 70 ? '极高' : score >= 45 ? '高' : score >= 20 ? '中' : '低',
      reasons: reasons.length ? reasons : ['未检出代理/VPN/Tor/机房等风险信号']
    };
  }

  function getJson(url) {
    return new Promise(function (resolve, reject) {
      if (typeof GM_xmlhttpRequest === 'function') {
        GM_xmlhttpRequest({
          method: 'GET', url: url, timeout: 10000,
          onload: function (r) {
            try { resolve(JSON.parse(r.responseText)); }
            catch (e) { reject(new Error('返回数据无法解析')); }
          },
          onerror: function () { reject(new Error('请求失败')); },
          ontimeout: function () { reject(new Error('请求超时')); }
        });
      } else {
        fetch(url).then(function (r) { return r.json(); }).then(resolve, reject);
      }
    });
  }

  function normalize(data) {
    if (!data || !(data.ip || data.query)) return null;
    var sec = data.security || {};
    return {
      ip: String(data.ip || data.query),
      country: String(data.country_name || data.country || ''),
      region: String(data.region || data.regionName || ''),
      city: String(data.city || ''),
      isp: String(data.isp || (data.connection && data.connection.isp) || data.org || ''),
      signals: {
        proxy: !!(data.proxy || sec.proxy),
        vpn: !!(data.vpn || sec.vpn),
        tor: !!(data.tor || sec.tor),
        hosting: !!(data.hosting || sec.hosting)
      }
    };
  }

  function show(html) {
    var old = document.getElementById('wr-ip-panel');
    if (old) old.remove();
    var panel = document.createElement('div');
    panel.id = 'wr-ip-panel';
    panel.style.cssText = 'position:fixed;right:16px;top:16px;z-index:2147483647;width:min(92vw,380px);' +
      'background:#161b22;color:#e6edf3;border:1px solid #30363d;border-radius:12px;padding:16px;' +
      'font:14px/1.7 sans-serif;box-shadow:0 8px 28px rgba(0,0,0,.45)';
    panel.innerHTML = html +
      '<div style="margin-top:10px;display:flex;gap:8px">' +
      '<a href="https://weiruan.org" target="_blank" rel="noopener" style="color:#58a6ff">威软科技</a>' +
      '<span style="flex:1"></span><button id="wr-ip-close">关闭</button></div>';
    document.body.appendChild(panel);
    panel.querySelector('#wr-ip-close').addEventListener('click', function () { panel.remove(); });
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function check() {
    show('<strong>🌐 威软·IP检测</strong><p>正在查询当前出口 IP…</p>');
    getJson('https://ipwho.is/')
      .then(function (d) {
        var info = normalize(d);
        if (!info || d.success === false) throw new Error('ipwho.is 无数据');
        return info;
      })
      .catch(function () {
        return getJson('https://ipapi.co/json/').then(function (d) {
          var info = normalize(d);
          if (!info) throw new Error('公开接口无数据');
          return info;
        });
      })
      .then(function (info) {
        var risk = riskScore(info.signals);
        var badges = [['代理', info.signals.proxy], ['VPN', info.signals.vpn],
          ['Tor', info.signals.tor], ['机房', info.signals.hosting]]
          .map(function (b) { return b[0] + (b[1] ? '⚠️' : '✅'); }).join(' · ');
        show('<strong>🌐 当前出口 IP</strong>' +
          '<div style="font:700 22px ui-monospace,monospace;word-break:break-all">' + esc(info.ip) + '</div>' +
          '<div>地区：' + esc([info.country, info.region, info.city].filter(Boolean).join(' ') || '未知') + '</div>' +
          '<div>ISP：' + esc(info.isp || '未知') + '</div>' +
          '<div>信号：' + badges + '</div>' +
          '<div>风险评分：<strong>' + risk.score + '/100 · ' + risk.level + '</strong></div>' +
          '<ul style="margin:4px 0;padding-left:18px">' +
          risk.reasons.map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') + '</ul>' +
          '<div style="color:#8b949e;font-size:12px">启发式估算；流媒体/AI 解锁请到检测页实测记录。</div>');
      })
      .catch(function (e) {
        show('<strong>🌐 威软·IP检测</strong><p>查询失败：' + esc(e.message) +
          '。检查网络/代理后重试。</p>');
      });
  }

  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('威软·检测当前 IP', check);
  }
})();
