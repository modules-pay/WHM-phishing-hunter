/*
 * Phishing Hunter - interatividade do painel (WHM e cPanel)
 *
 *  - desenha os gráficos a partir dos dados JSON embutidos na página:
 *      div.ph-chart[data-kind=hbars|columns|stack] com um bloco script type=application/json dentro
 *  - tooltip nas colunas e na barra de composição
 *  - ordenação das tabelas ao clicar no cabeçalho (th[data-sort])
 *  - confirmação de ações (form[data-confirm]) e "marcar todos" (input[data-checkall])
 *
 * Sem bibliotecas externas.
 */
(function () {
  'use strict';

  var SVGNS = 'http://www.w3.org/2000/svg';
  var root = document.querySelector('.ph');
  var locale = (root && root.getAttribute('data-locale')) || 'pt-BR';
  var nf1 = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  var nf0 = new Intl.NumberFormat(locale, { maximumFractionDigits: 0 });
  var pf = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

  function size(b) {
    var u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0, v = Math.abs(b || 0);
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (b < 0 ? '−' : '') + (i === 0 ? nf0.format(v) : (v >= 100 ? nf0 : nf1).format(v)) + ' ' + u[i];
  }
  function fmtFor(d) { return d.fmt === 'num' ? function (n) { return nf0.format(n || 0); } : size; }
  function pct(part, total) { return total > 0 ? pf.format(part * 100 / total) + '%' : '0%'; }
  function el(tag, attrs, parent) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) { if (attrs.hasOwnProperty(k)) { e.setAttribute(k, attrs[k]); } }
    if (parent) { parent.appendChild(e); }
    return e;
  }
  function html(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined) { e.textContent = text; }
    return e;
  }
  // Escala "redonda" em potências de 1024 para os eixos de tamanho
  function niceMax(max) {
    var unit = 1;
    while (max / unit >= 1024) { unit *= 1024; }
    var v = max / unit;
    var steps = [1, 2, 2.5, 4, 5, 8, 10, 20, 25, 40, 50, 80, 100, 200, 250, 400, 500, 800, 1000, 1024];
    for (var i = 0; i < steps.length; i++) { if (steps[i] >= v) { return steps[i] * unit; } }
    return max;
  }
  function tipFor(box) {
    var tip = html('div', 'chart-tip');
    tip.hidden = true;
    box.appendChild(tip);
    return function (ev, text) {
      if (text === null) { tip.hidden = true; return; }
      var r = box.getBoundingClientRect();
      tip.textContent = text; tip.hidden = false;
      var tx = ev.clientX - r.left + 12, ty = ev.clientY - r.top - 34;
      if (tx + tip.offsetWidth > r.width) { tx = ev.clientX - r.left - tip.offsetWidth - 12; }
      tip.style.left = tx + 'px'; tip.style.top = Math.max(0, ty) + 'px';
    };
  }

  // Coluna com topo arredondado (4px) e base reta, ancorada na linha de base
  function barPath(x, y, w, h) {
    var r = Math.min(4, w / 2, h);
    if (r <= 0) { return 'M' + x + ',' + (y + h) + 'V' + y + 'H' + (x + w) + 'V' + (y + h) + 'Z'; }
    return 'M' + x + ',' + (y + h) + 'V' + (y + r) + 'Q' + x + ',' + y + ' ' + (x + r) + ',' + y +
      'H' + (x + w - r) + 'Q' + (x + w) + ',' + y + ' ' + (x + w) + ',' + (y + r) + 'V' + (y + h) + 'Z';
  }

  // ------------------------------------------------------------ colunas (uso por dia)
  function renderColumns(box, d) {
    var fmt = fmtFor(d);
    var series = d.series || [];
    var max = 0;
    series.forEach(function (p) { max = Math.max(max, p.value); });
    if (!series.length || max === 0) { box.appendChild(html('div', 'chart-empty', d.empty || '')); return; }
    var W = 900, H = 220, padL = 64, padR = 8, padT = 10, padB = 26;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    var n = series.length, slot = plotW / n;
    var barW = Math.max(2, Math.min(28, slot * 0.62));
    var top = d.fmt === 'num' ? Math.max(4, Math.ceil(max / 4) * 4) : niceMax(max);
    var svg = el('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'chart-bars', role: 'img', 'aria-label': d.aria || '' });
    for (var i = 0; i <= 4; i++) {
      var y = padT + plotH - plotH * i / 4;
      el('line', { class: 'grid', x1: padL, x2: W - padR, y1: y, y2: y }, svg);
      el('text', { class: 'axis', x: padL - 6, y: y + 4, 'text-anchor': 'end' }, svg).textContent = fmt(top * i / 4);
    }
    var show = tipFor(box);
    var every = Math.ceil(n / 10);
    series.forEach(function (p, idx) {
      var cx = padL + slot * idx + slot / 2, h = plotH * p.value / top;
      if (p.value > 0) { el('path', { class: 'col', d: barPath(cx - barW / 2, padT + plotH - h, barW, Math.max(1, h)) }, svg); }
      var text = p.label + ' — ' + fmt(p.value);
      var hit = el('rect', { class: 'hit', x: padL + slot * idx, y: padT, width: slot, height: plotH }, svg);
      hit.addEventListener('mousemove', function (ev) { show(ev, text); });
      hit.addEventListener('mouseleave', function (ev) { show(ev, null); });
      if (idx % every === 0 || idx === n - 1) {
        el('text', { class: 'axis', x: cx, y: H - 8, 'text-anchor': 'middle' }, svg).textContent = p.label;
      }
    });
    el('line', { class: 'baseline', x1: padL, x2: W - padR, y1: padT + plotH, y2: padT + plotH }, svg);
    box.insertBefore(svg, box.firstChild);
  }

  // ------------------------------------------------------------ barras horizontais (tamanhos)
  function renderHbars(box, d) {
    var fmt = fmtFor(d);
    var rows = (d.rows || []).slice(0, d.limit || 10);
    if (!rows.length) { box.appendChild(html('div', 'chart-empty', d.empty || '')); return; }
    var total = 0, max = 1;
    (d.rows || []).forEach(function (r) { total += r.value; });
    rows.forEach(function (r) { max = Math.max(max, r.value); });
    var wrap = html('div', 'hbars');
    rows.forEach(function (r) {
      var row = html('div', 'hbar');
      row.title = r.label + ': ' + fmt(r.value);
      var lab = html('div', 'hbar-label');
      if (r.href) { var a = html('a', '', r.label); a.href = r.href; lab.appendChild(a); }
      else { lab.appendChild(document.createTextNode(r.label)); }
      if (r.sub) { lab.appendChild(document.createTextNode(' ')); lab.appendChild(html('small', '', r.sub)); }
      var track = html('div', 'hbar-track'), fill = html('div', 'hbar-fill');
      fill.style.width = (r.value > 0 ? Math.max(1.5, r.value * 100 / max) : 0) + '%';
      track.appendChild(fill);
      var val = html('div', 'hbar-val', fmt(r.value) + ' ');
      val.appendChild(html('small', '', pct(r.value, total)));
      row.appendChild(lab); row.appendChild(track); row.appendChild(val);
      wrap.appendChild(row);
    });
    box.appendChild(wrap);
  }

  // ------------------------------------------------------------ composição por categoria
  function renderStack(box, d) {
    var parts = d.parts || [], total = 0;
    parts.forEach(function (p) { total += p.value; });
    if (!total) { box.appendChild(html('div', 'chart-empty', d.empty || '')); return; }
    var bar = html('div', 'stackbar');
    var show = tipFor(box);
    parts.forEach(function (p) {
      if (p.value <= 0) { return; }
      var seg = html('div', 'stack-seg s' + p.slot);
      seg.style.flexGrow = p.value;
      seg.style.flexBasis = '0';
      seg.style.minWidth = '3px';
      var text = p.label + ' — ' + size(p.value) + ' (' + pct(p.value, total) + ')';
      seg.setAttribute('aria-label', text);
      seg.addEventListener('mousemove', function (ev) { show(ev, text); });
      seg.addEventListener('mouseleave', function (ev) { show(ev, null); });
      bar.appendChild(seg);
    });
    var legend = html('div', 'legend');
    parts.forEach(function (p) {
      if (p.value <= 0) { return; }
      var s = html('span');
      s.appendChild(html('i', 'sw s' + p.slot));
      s.appendChild(document.createTextNode(p.label + ' '));
      s.appendChild(html('b', '', size(p.value)));
      s.appendChild(html('small', '', ' ' + pct(p.value, total)));
      legend.appendChild(s);
    });
    box.insertBefore(legend, box.firstChild);
    box.insertBefore(bar, legend);
  }

  document.querySelectorAll('.ph .ph-chart').forEach(function (box) {
    var src = box.querySelector('script[type="application/json"]');
    var data = {};
    try { data = JSON.parse(src ? src.textContent : '{}'); } catch (e) { return; }
    box.classList.add('chart');
    var kind = box.getAttribute('data-kind');
    if (kind === 'hbars') { renderHbars(box, data); }
    else if (kind === 'stack') { renderStack(box, data); }
    else { renderColumns(box, data); }
  });

  // ------------------------------------------------------------ ordenação de tabelas
  function cellValue(td) {
    var v = td.getAttribute('data-v');
    if (v === null) { v = td.textContent.trim(); }
    var n = parseFloat(v);
    return (v !== '' && !isNaN(n) && /^-?[\d.]+$/.test(v)) ? n : v.toLowerCase();
  }
  document.querySelectorAll('.ph table.t th[data-sort]').forEach(function (th) {
    th.addEventListener('click', function () {
      var table = th.closest('table'), tbody = table.tBodies[0];
      var idx = Array.prototype.indexOf.call(th.parentNode.children, th);
      var dir = th.getAttribute('data-dir') === 'desc' ? 'asc' : 'desc';
      table.querySelectorAll('th[data-sort]').forEach(function (o) { o.removeAttribute('data-dir'); });
      th.setAttribute('data-dir', dir);
      var rows = Array.prototype.slice.call(tbody.rows);
      rows.sort(function (a, b) {
        var x = cellValue(a.cells[idx]), y = cellValue(b.cells[idx]);
        var c = (typeof x === 'number' && typeof y === 'number') ? x - y : String(x).localeCompare(String(y), locale);
        return dir === 'asc' ? c : -c;
      });
      rows.forEach(function (r) { tbody.appendChild(r); });
    });
  });

  // ------------------------------------------------------------ confirmações, "marcar todos" e total selecionado
  document.querySelectorAll('.ph form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) { if (!window.confirm(f.getAttribute('data-confirm'))) { ev.preventDefault(); } });
  });
  document.querySelectorAll('.ph button[data-confirm]').forEach(function (b) {
    b.addEventListener('click', function (ev) { if (!window.confirm(b.getAttribute('data-confirm'))) { ev.preventDefault(); } });
  });
  document.querySelectorAll('.ph [data-checkall]').forEach(function (c) {
    c.addEventListener('change', function () {
      document.querySelectorAll('.ph input[name="' + c.getAttribute('data-checkall') + '"]').forEach(function (x) { x.checked = c.checked; });
      document.dispatchEvent(new Event('ph-selection'));
    });
  });
  document.querySelectorAll('.ph [data-selsum]').forEach(function (out) {
    var name = out.getAttribute('data-selsum');
    function upd() {
      var t = 0, n = 0;
      document.querySelectorAll('.ph input[name="' + name + '"]:checked').forEach(function (x) { t += parseFloat(x.getAttribute('data-bytes') || '0'); n++; });
      out.textContent = n ? n + ' · ' + size(t) : '';
    }
    document.querySelectorAll('.ph input[name="' + name + '"]').forEach(function (x) { x.addEventListener('change', upd); });
    document.addEventListener('ph-selection', upd);
    upd();
  });
})();
