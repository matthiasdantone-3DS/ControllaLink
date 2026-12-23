(function () {
  'use strict';

  var A = window.ControllaLinkAnalyzer;
  var Acc = window.ControllaLinkAccount;

  var urlInput = document.getElementById('urlInput');
  var analyzeBtn = document.getElementById('analyzeBtn');
  var resultEl = document.getElementById('result');

  var HISTORY_KEY = 'controllalink_history';

  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]'); } catch (e) { return []; }
  }
  function saveHistory(h) { localStorage.setItem(HISTORY_KEY, JSON.stringify(h.slice(0, 30))); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  function levelLabel(l) {
    if (l === 'basso') return 'Basso';
    if (l === 'medio') return 'Medio';
    return 'Alto';
  }

  function renderResult(a) {
    if (!a.valid) {
      resultEl.classList.remove('hidden');
      resultEl.innerHTML = '<div class="card"><p class="warn alto">' + esc(a.error || 'Link non valido.') + '</p></div>';
      return;
    }
    var p = a.parts;
    var html = '';
    html += '<div class="card">';
    html += '<div class="row" style="justify-content:space-between;align-items:center;">';
    html += '<h2>Risultato</h2>';
    html += '<span class="badge ' + a.risk.level + '">' + levelLabel(a.risk.level) + ' rischio</span>';
    html += '</div>';
    html += '<p>Punteggio rischio: <strong>' + a.risk.score + '</strong>. ' + (a.risk.reasons.length ? 'Motivi: ' + esc(a.risk.reasons.join('; ')) + '.' : 'Nessun motivo di rischio evidente.') + '</p>';

    html += '<div class="section"><h3>Dove porta davvero</h3>';
    html += '<dl class="kv">';
    html += '<dt>URL normalizzato</dt><dd class="code">' + esc(a.normalized) + '</dd>';
    html += '<dt>Schema</dt><dd>' + esc(p.scheme) + (p.scheme === 'https' ? ' (cifrato)' : ' (non cifrato)') + '</dd>';
    html += '<dt>Host</dt><dd class="code">' + esc(p.host) + '</dd>';
    html += '<dt>Dominio vero (registrato)</dt><dd class="code">' + esc(p.registeredDomain) + '</dd>';
    html += '<dt>Sottodomini</dt><dd>' + (p.subdomains.length ? esc(p.subdomains.join('.')) : '(nessuno)') + '</dd>';
    html += '<dt>TLD</dt><dd>.' + esc(p.tld) + (p.multiPartTld ? ' (multi-parte)' : '') + '</dd>';
    if (p.port) html += '<dt>Porta</dt><dd>' + esc(p.port) + '</dd>';
    if (p.username || p.password) html += '<dt>Credenziali nel link</dt><dd class="code">' + esc(p.username) + (p.password ? ':***' : '') + '</dd>';
    html += '<dt>Percorso</dt><dd class="code">' + esc(p.path || '/') + '</dd>';
    html += '<dt>Frammento</dt><dd class="code">' + esc(p.fragment || '(nessuno)') + '</dd>';
    html += '</dl></div>';

    // params
    html += '<div class="section"><h3>Parametri della query (' + p.params.length + ')</h3>';
    if (p.params.length === 0) {
      html += '<p class="hint">Nessun parametro.</p>';
    } else {
      html += '<ul class="list">';
      p.params.forEach(function (param) {
        var tag = '';
        if (param.tracking) tag = ' <span class="badge medio">tracciamento</span>';
        if (param.redirect) tag += ' <span class="badge alto">reindirizzamento</span>';
        html += '<li><strong class="code">' + esc(param.key) + '</strong> = <span class="code">' + esc(param.decoded) + '</span>' + tag + '</li>';
      });
      html += '</ul>';
    }
    html += '</div>';

    // destinations
    if (a.destinations && a.destinations.length) {
      html += '<div class="section"><h3>Reindirizzamenti rilevati</h3><ul class="list">';
      a.destinations.forEach(function (d) {
        html += '<li>Parametro <strong>' + esc(d.key) + '</strong> porta a: <span class="code">' + esc(d.url) + '</span>' + (d.host ? ' (host: ' + esc(d.host) + ')' : '') + '</li>';
      });
      html += '</ul></div>';
    }

    // warnings
    html += '<div class="section"><h3>Avvisi (' + a.warnings.length + ')</h3>';
    if (a.warnings.length === 0) html += '<p class="hint">Nessun avviso.</p>';
    else {
      a.warnings.forEach(function (w) {
        html += '<div class="warn ' + w.level + '"><strong>' + esc(w.code) + '</strong>: ' + esc(w.text) + '</div>';
      });
    }
    html += '</div>';

    // tracking summary
    if (a.trackingParams.length) {
      html += '<div class="section"><h3>Parametri di tracciamento</h3>';
      html += '<p>' + a.trackingParams.length + ' trovati: ' + esc(a.trackingParams.map(function(x){return x.key;}).join(', ')) + '.</p>';
      var clean = new URL(a.normalized);
      a.trackingParams.forEach(function (t) { clean.searchParams.delete(t.key); });
      html += '<p class="hint">Versione senza tracking: <span class="code">' + esc(clean.toString()) + '</span></p>';
      html += '</div>';
    }

    html += '<div class="section"><button id="openBtn" class="btn primary">Apri il link (dopo conferma)</button> ';
    html += '<button id="copyBtn" class="btn secondary">Copia link pulito</button></div>';
    html += '</div>';

    resultEl.classList.remove('hidden');
    resultEl.innerHTML = html;

    document.getElementById('openBtn').addEventListener('click', function () {
      openModal(a.normalized, a.risk.level);
    });
    document.getElementById('copyBtn').addEventListener('click', function () {
      var cleanUrl = a.normalized;
      try {
        var c = new URL(a.normalized);
        a.trackingParams.forEach(function (t) { c.searchParams.delete(t.key); });
        cleanUrl = c.toString();
      } catch (e) {}
      if (navigator.clipboard) navigator.clipboard.writeText(cleanUrl).then(function(){ alert('Copiato.'); });
      else alert(cleanUrl);
    });

    // save history
    var h = loadHistory();
    h.unshift({ url: a.raw, level: a.risk.level, ts: Date.now() });
    // dedupe
    var seen = {};
    h = h.filter(function (e) { if (seen[e.url]) return false; seen[e.url]=true; return true; });
    saveHistory(h);
    renderHistory();
  }

  function openModal(url, level) {
    var modal = document.getElementById('modal');
    var text = document.getElementById('modalText');
    var check = document.getElementById('confirmCheck');
    var doOpen = document.getElementById('doOpen');
    text.textContent = 'Stai per aprire: ' + url + (level === 'alto' ? ' (RISCHIO ALTO)' : '');
    check.checked = false;
    doOpen.disabled = true;
    modal.classList.remove('hidden');
    modal.dataset.url = url;
    check.onchange = function () { doOpen.disabled = !check.checked; };
  }

  document.getElementById('cancelOpen').addEventListener('click', function () {
    document.getElementById('modal').classList.add('hidden');
  });
  document.getElementById('doOpen').addEventListener('click', function () {
    var url = document.getElementById('modal').dataset.url;
    window.open(url, '_blank', 'noopener,noreferrer');
    document.getElementById('modal').classList.add('hidden');
  });

  function renderHistory() {
    var list = document.getElementById('historyList');
    var empty = document.getElementById('historyEmpty');
    var h = loadHistory();
    list.innerHTML = '';
    if (h.length === 0) { empty.style.display = ''; return; }
    empty.style.display = 'none';
    h.forEach(function (e) {
      var li = document.createElement('li');
      var span = document.createElement('span');
      span.className = 'u';
      span.textContent = e.url;
      var r = document.createElement('span');
      r.className = 'r badge ' + e.level;
      r.textContent = levelLabel(e.level);
      li.appendChild(span);
      li.appendChild(r);
      li.addEventListener('click', function () {
        urlInput.value = e.url;
        switchTab('analyze');
        analyzeBtn.click();
      });
      list.appendChild(li);
    });
  }

  document.getElementById('clearHistory').addEventListener('click', function () {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  function switchTab(name) {
    document.querySelectorAll('.tab').forEach(function (t) {
      var active = t.dataset.tab === name;
      t.classList.toggle('active', active);
      t.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach(function (p) {
      p.classList.toggle('active', p.id === 'tab-' + name);
    });
  }
  document.querySelectorAll('.tab').forEach(function (t) {
    t.addEventListener('click', function () { switchTab(t.dataset.tab); });
  });

  function analyze() {
    var v = urlInput.value.trim();
    if (!v) { urlInput.focus(); return; }
    var res = A.analyzeUrl(v);
    renderResult(res);
  }
  analyzeBtn.addEventListener('click', analyze);
  urlInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') analyze(); });

  // Account
  function refreshAccount() {
    var u = Acc.currentUser();
    var status = document.getElementById('accountStatus');
    var forms = document.getElementById('authForms');
    var logged = document.getElementById('loggedPanel');
    if (u) {
      status.textContent = 'Accesso attivo.';
      forms.classList.add('hidden');
      logged.classList.remove('hidden');
      document.getElementById('currentUser').textContent = u;
    } else {
      status.textContent = 'Nessun accesso.';
      forms.classList.remove('hidden');
      logged.classList.add('hidden');
    }
  }

  function setMsg(m) { document.getElementById('accountMsg').textContent = m; }

  document.getElementById('regBtn').addEventListener('click', async function () {
    var u = document.getElementById('regUser').value;
    var p = document.getElementById('regPass').value;
    var r = await Acc.register(u, p);
    if (r.ok) { setMsg('Account creato.'); refreshAccount(); }
    else setMsg(r.error);
  });
  document.getElementById('loginBtn').addEventListener('click', async function () {
    var u = document.getElementById('loginUser').value;
    var p = document.getElementById('loginPass').value;
    var r = await Acc.login(u, p);
    if (r.ok) { setMsg('Accesso effettuato.'); refreshAccount(); }
    else setMsg(r.error);
  });
  document.getElementById('logoutBtn').addEventListener('click', function () {
    Acc.logout();
    setMsg('Disconnesso.');
    refreshAccount();
  });

  refreshAccount();
  renderHistory();
})();
