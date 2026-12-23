/* weiruan-ip-checker 前端逻辑 · 威软科技 weiruan.org · GPL-3.0 */
(function () {
  'use strict';
  var C = window.WRIP;
  var $ = function (id) { return document.getElementById(id); };
  var state = { info: null, risk: null, unlock: {} };
  var UNLOCK_KEY = 'wr-ip-unlock';

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function setStatus(msg, isErr) {
    var el = $('status'); el.textContent = msg || '';
    el.className = 'status' + (isErr ? ' err' : '');
  }
  function downloadText(name, text, mime) {
    var blob = new Blob([text], { type: (mime || 'text/plain') + ';charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  /* 多个公开接口依次尝试（均为 HTTPS、免 Key 的公开服务） */
  var PROVIDERS = [
    { name: 'ipwho.is', url: function (ip) { return 'https://ipwho.is/' + (ip || ''); } },
    { name: 'ipapi.co', url: function (ip) { return 'https://ipapi.co/' + (ip ? ip + '/' : '') + 'json/'; } }
  ];
  function queryIp(ip) {
    var idx = 0, errors = [];
    function attempt() {
      if (idx >= PROVIDERS.length) {
        return Promise.reject(new Error(errors.join('；') || '全部接口失败'));
      }
      var p = PROVIDERS[idx++];
      return fetch(p.url(ip)).then(function (r) {
        if (!r.ok) throw new Error(p.name + ' HTTP ' + r.status);
        return r.json();
      }).then(function (data) {
        if (data && data.success === false) throw new Error(p.name + ' ' + (data.message || '查询失败'));
        var info = C.normalizeIpInfo(data);
        if (!info) throw new Error(p.name + ' 返回数据无法识别');
        info.source = p.name;
        return info;
      }).catch(function (e) { errors.push(e.message); return attempt(); });
    }
    return attempt();
  }

  function renderInfo() {
    var info = state.info, risk = state.risk;
    if (!info) { $('infoResult').innerHTML = ''; return; }
    var sig = info.signals;
    var badges = [
      ['代理', sig.proxy], ['VPN', sig.vpn], ['Tor', sig.tor], ['机房IP', sig.hosting]
    ].map(function (b) {
      return '<span class="badge' + (b[1] ? ' bad' : ' ok') + '">' +
        b[0] + (b[1] ? ' 是' : ' 否') + '</span>';
    }).join(' ');
    $('infoResult').innerHTML =
      '<div class="ipbig">' + esc(info.ip) + '</div>' +
      '<table>' +
      '<tr><th>类型</th><td>IPv' + info.version + ' · ' + esc(info.class) + '</td></tr>' +
      '<tr><th>地区</th><td>' + esc([info.country, info.region, info.city].filter(Boolean).join(' ') || '未知') +
        (info.countryCode ? '（' + esc(info.countryCode) + '）' : '') + '</td></tr>' +
      '<tr><th>ISP / 组织</th><td>' + esc(info.isp || info.org || '未知') +
        (info.asn ? ' · ' + esc(info.asn) : '') + '</td></tr>' +
      '<tr><th>时区</th><td>' + esc(info.timezone || '未知') + '</td></tr>' +
      '<tr><th>信号</th><td>' + badges + '</td></tr>' +
      '<tr><th>数据来源</th><td>' + esc(info.source || '') + '（公开接口）</td></tr></table>' +
      '<div class="risk"><div class="riskhead">风险评分 <strong>' + risk.score +
      '/100 · ' + esc(risk.level) + '</strong></div>' +
      '<div class="bar"><i style="width:' + risk.score + '%"></i></div>' +
      '<ul>' + risk.reasons.map(function (r) { return '<li>' + esc(r) + '</li>'; }).join('') +
      '</ul><p class="sub">启发式估算（代理/VPN/Tor/机房等公开信号加权），不是厂商官方判定；住宅 IP 通常更低。</p></div>';
  }

  function doQuery(ip) {
    setStatus('正在查询' + (ip ? ' ' + ip : '本机 IP') + '…');
    queryIp(ip).then(function (info) {
      state.info = info;
      var signals = Object.assign({}, info.signals, { class: info.class });
      state.risk = C.riskScore(signals);
      renderInfo();
      setStatus('查询完成。');
    }).catch(function (e) {
      setStatus('查询失败：' + e.message + '。检查网络/代理后重试，或换个 IP 再查。', true);
    });
  }
  $('queryMine').addEventListener('click', function () { doQuery(''); });
  $('queryIp').addEventListener('click', function () {
    var ip = $('ipInput').value.trim();
    if (!C.ipVersion(ip)) { setStatus('IP 格式不对，填 IPv4 或 IPv6 地址。', true); return; }
    doQuery(ip);
  });

  /* ---------- 解锁清单 ---------- */
  try { state.unlock = JSON.parse(localStorage.getItem(UNLOCK_KEY) || '{}'); }
  catch (e) { state.unlock = {}; }

  function renderUnlock() {
    $('unlockList').innerHTML = C.SERVICES.map(function (svc) {
      var cur = state.unlock[svc.id] || 'unknown';
      var opts = C.UNLOCK_STATES.map(function (st) {
        return '<option value="' + st + '"' + (st === cur ? ' selected' : '') + '>' +
          C.UNLOCK_LABELS[st] + '</option>';
      }).join('');
      return '<div class="svc"><span class="svcname">' +
        (svc.kind === 'ai' ? '🤖' : '🎬') + ' ' + esc(svc.name) + '</span>' +
        '<a href="' + esc(svc.url) + '" target="_blank" rel="noopener">去实测 ↗</a>' +
        '<select data-svc="' + svc.id + '">' + opts + '</select></div>';
    }).join('');
    $('unlockList').querySelectorAll('select[data-svc]').forEach(function (sel) {
      sel.addEventListener('change', function () {
        state.unlock[sel.getAttribute('data-svc')] = sel.value;
        localStorage.setItem(UNLOCK_KEY, JSON.stringify(state.unlock));
        renderUnlockSummary();
      });
    });
    renderUnlockSummary();
  }
  function renderUnlockSummary() {
    var sum = C.summarizeUnlock(state.unlock);
    $('unlockSummary').textContent = '解锁评级：' + sum.grade + ' · 已测 ' + sum.tested +
      '/' + sum.total + ' · 完整 ' + sum.full + ' · 部分 ' + sum.partial +
      ' · 未解锁 ' + sum.blocked + (sum.tested ? ' · 得分 ' + sum.score : '');
  }
  $('resetUnlock').addEventListener('click', function () {
    state.unlock = {};
    localStorage.removeItem(UNLOCK_KEY);
    renderUnlock();
  });
  renderUnlock();

  /* ---------- 报告 ---------- */
  $('copyReport').addEventListener('click', function () {
    var md = C.buildReport(state.info, state.risk, state.unlock,
      { showFullIp: $('showFullIp').checked });
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(md).then(
        function () { setStatus('报告已复制（IP ' + ($('showFullIp').checked ? '完整' : '已打码') + '）。'); },
        function () { setStatus('复制失败，改用下载报告。', true); });
    } else setStatus('当前浏览器不支持自动复制，改用下载报告。', true);
  });
  $('dlReport').addEventListener('click', function () {
    downloadText('ip-report.md', C.buildReport(state.info, state.risk, state.unlock,
      { showFullIp: $('showFullIp').checked }), 'text/markdown');
    setStatus('报告已下载。');
  });

  doQuery('');
})();
