// ControllaLink - analisi URL lato client (nessun segreto qui)
(function (root) {
  'use strict';

  const MULTI_PART_TLDS = new Set([
    'co.uk','org.uk','ac.uk','gov.uk','net.uk','me.uk','ltd.uk','plc.uk',
    'com.au','org.au','net.au','edu.au','gov.au',
    'co.jp','or.jp','ne.jp','ac.jp','go.jp',
    'com.br','com.ar','com.mx','co.nz','co.za','co.in','co.id','co.th',
    'com.cn','org.cn','net.cn','com.hk','com.sg','com.tw'
  ]);

  const TRACKING_KEYS = new Set([
    'utm_source','utm_medium','utm_campaign','utm_term','utm_content','utm_id','utm_name',
    'fbclid','gclid','msclkid','dclid','yclid','twclid','li_fat_id',
    '_ga','_gl','mc_cid','mc_eid','igshid','si','s_kwcid','vero_id',
    'ref','ref_src','source','src','campaign','medium','affiliate','aff','partner'
  ]);

  const REDIRECT_KEYS = new Set([
    'redirect','redirect_url','redirect_uri','redirect_to','url','next','target','dest',
    'destination','continue','return','return_url','returnto','goto','link','to','redir',
    'forward','location','out','exit'
  ]);

  const SHORTENERS = new Set([
    'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rb.gy',
    'shorturl.at','tiny.cc','shrtco.de','v.gd','qr.ae','rebrand.ly','bl.ink','soo.gd',
    'clck.ru','adf.ly','bc.vc','po.st','mcaf.ee'
  ]);

  const SUSPICIOUS_TLDS = new Set([
    'tk','ml','ga','cf','gq','zip','mov','top','xyz','click','link','work','party',
    'review','country','stream','download','racing','win','bid','loan','date','faith',
    'cricket','science','accountant','men','gdn','kim','buzz','rest','fit','cam'
  ]);

  function isIp(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      return host.split('.').every(function (p) { var n = +p; return n >= 0 && n <= 255; });
    }
    return /^\[?[0-9a-f:]+\]?$/i.test(host) && host.indexOf(':') !== -1;
  }

  function hasNonAscii(s) { return /[^\x00-\x7F]/.test(s); }

  function registeredDomain(host) {
    if (isIp(host)) return host;
    var labels = host.split('.').filter(Boolean);
    if (labels.length <= 2) return host;
    var last2 = labels.slice(-2).join('.');
    if (MULTI_PART_TLDS.has(last2) && labels.length >= 3) {
      return labels.slice(-3).join('.');
    }
    return labels.slice(-2).join('.');
  }

  function parseParams(search) {
    var out = [];
    if (!search || search === '?') return out;
    var q = search.charAt(0) === '?' ? search.slice(1) : search;
    if (!q) return out;
    q.split('&').forEach(function (pair) {
      if (pair === '') return;
      var eq = pair.indexOf('=');
      var key, val;
      if (eq === -1) { key = pair; val = ''; }
      else { key = pair.slice(0, eq); val = pair.slice(eq + 1); }
      try { key = decodeURIComponent(key.replace(/\+/g, ' ')); } catch (e) {}
      var decodedVal = val;
      try { decodedVal = decodeURIComponent(val.replace(/\+/g, ' ')); } catch (e) {}
      var lk = key.toLowerCase();
      var tracking = TRACKING_KEYS.has(lk) || /utm|click|track|fbclid|gclid/i.test(lk);
      var redirect = REDIRECT_KEYS.has(lk);
      out.push({ key: key, value: val, decoded: decodedVal, tracking: tracking, redirect: redirect });
    });
    return out;
  }

  function analyzeUrl(rawInput) {
    var result = { raw: rawInput, valid: false };
    var input = String(rawInput == null ? '' : rawInput).trim();
    if (!input) {
      result.error = 'Inserisci un link da controllare.';
      return result;
    }

    var original = input;
    var hadScheme = /^[a-z][a-z0-9+.-]*:/i.test(input);
    if (!hadScheme) input = 'https://' + input;

    var url;
    try { url = new URL(input); } catch (e) {
      result.error = 'Il link non è valido: ' + (e && e.message ? e.message : 'errore di analisi');
      return result;
    }

    var protocol = url.protocol; // includes colon
    var host = url.hostname;
    var port = url.port;
    var username = url.username;
    var password = url.password;
    var path = url.pathname;
    var search = url.search;
    var hash = url.hash;
    var params = parseParams(search);

    var reg = registeredDomain(host);
    var labels = host.split('.').filter(Boolean);
    var regLabels = reg.split('.').filter(Boolean).length;
    var subdomains = labels.slice(0, Math.max(0, labels.length - regLabels));
    var tld = labels.length ? labels[labels.length - 1] : '';
    var multiPart = MULTI_PART_TLDS.has(labels.slice(-2).join('.'));

    var warnings = [];
    var score = 0;
    var reasons = [];

    function warn(level, code, text) { warnings.push({ level: level, code: code, text: text }); }
    function addScore(n, reason) { score += n; if (reason) reasons.push(reason); }

    // Scheme checks
    var scheme = protocol.replace(':', '').toLowerCase();
    if (scheme === 'javascript' || scheme === 'vbscript' || scheme === 'data' || scheme === 'file') {
      addScore(10, 'Schema pericoloso: ' + scheme + ': (può eseguire codice)');
      warn('alto', 'dangerous-scheme', 'Lo schema "' + scheme + ':" può eseguire codice o aprire file locali. Non aprire.');
    } else if (scheme !== 'https') {
      if (scheme === 'http') {
        addScore(3, 'Connessione non cifrata (HTTP)');
        warn('medio', 'http', 'Usa HTTP, non HTTPS: i dati viaggiano in chiaro e il sito può essere alterato.');
      } else {
        addScore(2, 'Schema non standard: ' + scheme);
        warn('medio', 'odd-scheme', 'Schema non comune: ' + scheme + '.');
      }
    }

    if (!hadScheme && rawInput.indexOf('://') === -1) {
      warn('basso', 'no-scheme', 'Hai incollato un link senza schema: è stato assunto HTTPS.');
    }

    // Host checks
    if (isIp(host)) {
      addScore(3, 'L\'host è un indirizzo IP, non un nome di dominio');
      warn('alto', 'ip-host', 'L\'host è un indirizzo IP. I siti legittimi usano quasi sempre un nome di dominio.');
    }
    if (hasNonAscii(host) || hasNonAscii(original)) {
      addScore(3, 'Caratteri non ASCII nel dominio (possibile homograph)');
      warn('alto', 'idn', 'Il link contiene caratteri non ASCII. Può essere un attacco homograph (lettere che sembrano altre).');
    }
    if (host.toLowerCase().indexOf('xn--') !== -1) {
      addScore(2, 'Dominio punycode (IDN)');
      warn('medio', 'punycode', 'Dominio in punycode (xn--). Verifica che sia il sito vero.');
    }

    // userinfo
    if (username || password) {
      addScore(4, 'Credenziali incorporate nel link (user:pass@host)');
      warn('alto', 'userinfo', 'Il link contiene nome utente/password prima della @. Il browser può ignorare la parte prima della @ e aprire il vero host: ' + host);
    }

    // shortener
    var hostLower = host.toLowerCase();
    if (SHORTENERS.has(hostLower)) {
      addScore(2, 'Servizio di abbreviazione link (destinazione nascosta)');
      warn('medio', 'shortener', 'È un link abbreviato: la destinazione vera è nascosta fino all\'apertura.');
    }

    // suspicious tld
    if (SUSPICIOUS_TLDS.has(tld.toLowerCase())) {
      addScore(2, 'TLD sospetto: .' + tld);
      warn('medio', 'suspicious-tld', 'Il dominio termina con .' + tld + ', spesso usato da siti poco affidabili.');
    }

    // subdomains
    if (subdomains.length >= 4) {
      addScore(2, 'Molti sottodomini (' + subdomains.length + ')');
      warn('medio', 'many-subdomains', 'Ci sono ' + subdomains.length + ' sottodomini: può servire a confondere.');
    }
    // deceptive: brand-like words in subdomains while registered domain differs
    var deceptiveBrands = ['paypal','apple','google','microsoft','amazon','facebook','instagram','netflix','bank','poste','unicredit','intesa','bpm','fineco','paypal','ebay'];
    var subStr = subdomains.join('.').toLowerCase();
    var brandHit = deceptiveBrands.filter(function (b) { return subStr.indexOf(b) !== -1; });
    if (brandHit.length && reg.toLowerCase().indexOf(brandHit[0]) === -1) {
      addScore(4, 'Nome di marca nei sottodomini ma dominio diverso (' + brandHit.join(', ') + ')');
      warn('alto', 'deceptive-subdomain', 'Il link usa il nome "' + brandHit.join(', ') + '" in un sottodominio, ma il dominio vero è ' + reg + '. Possibile phishing.');
    }

    // port
    if (port) {
      var p = +port;
      var standard = (scheme === 'https' && p === 443) || (scheme === 'http' && p === 80);
      if (!standard) {
        addScore(1, 'Porta non standard: ' + port);
        warn('basso', 'nonstandard-port', 'Porta non standard: ' + port + '.');
      }
    }

    // tracking params
    var trackingParams = params.filter(function (p) { return p.tracking; });
    if (trackingParams.length) {
      addScore(Math.min(3, trackingParams.length), trackingParams.length + ' parametro/i di tracciamento');
      warn('basso', 'tracking', 'Presenti ' + trackingParams.length + ' parametri di tracciamento (es. UTM, click id). Rimuovili per più privacy.');
    }

    // redirect params
    var redirectParams = params.filter(function (p) { return p.redirect; });
    if (redirectParams.length) {
      addScore(2, 'Parametri che indicano reindirizzamento');
      warn('medio', 'redirect-param', 'Ci sono parametri che possono reindirizzare altrove: ' + redirectParams.map(function(p){return p.key;}).join(', ') + '.');
    }

    // percent encoding / obfuscation
    if (/%[0-9a-f]{2}/i.test(host + path)) {
      // decode host/path? just warn if suspicious double encoding
    }
    if (input.indexOf('%2f') !== -1 || input.indexOf('%2F') !== -1) {
      addScore(1, 'Codifica percentuale nel percorso');
      warn('basso', 'percent-encoding', 'Il percorso contiene codifica percentuale (/).');
    }

    // length
    if (original.length > 200) {
      addScore(1, 'Link molto lungo');
      warn('basso', 'long-url', 'Link molto lungo (' + original.length + ' caratteri).');
    }

    // fragment with javascript
    if (/javascript:/i.test(hash)) {
      addScore(5, 'JavaScript nel frammento');
      warn('alto', 'js-fragment', 'Il frammento contiene JavaScript.');
    }

    // query with javascript
    params.forEach(function (p) {
      if (/javascript:/i.test(p.decoded)) {
        addScore(3, 'JavaScript in un parametro');
        warn('alto', 'js-param', 'Un parametro contiene JavaScript.');
      }
    });

    // redirect destinations extracted
    var destinations = [];
    redirectParams.forEach(function (p) {
      var v = p.decoded || p.value;
      if (v) {
        try {
          var u2 = new URL(v, url.href);
          destinations.push({ key: p.key, url: u2.href, host: u2.hostname });
        } catch (e) {
          destinations.push({ key: p.key, url: v, host: '' });
        }
      }
    });

    // homograph lookalikes: mixed scripts
    // detect if host has both latin and cyrillic/greek
    if (/[а-яА-Я]/.test(host) || /[α-ωΑ-Ω]/.test(host)) {
      addScore(3, 'Caratteri cirillici/greci nel dominio');
      warn('alto', 'mixed-script', 'Caratteri cirillici o greci nel dominio: possibile spoofing.');
    }

    // level
    var level = 'basso';
    if (score >= 6) level = 'alto';
    else if (score >= 3) level = 'medio';

    // if any alto warning, force alto
    if (warnings.some(function (w) { return w.level === 'alto'; })) {
      if (level !== 'alto') level = 'alto';
    }

    result.valid = true;
    result.parts = {
      scheme: scheme,
      protocol: protocol,
      username: username,
      password: password,
      host: host,
      registeredDomain: reg,
      subdomains: subdomains,
      tld: tld,
      multiPartTld: multiPart,
      port: port || null,
      path: path,
      query: search,
      fragment: hash,
      params: params
    };
    result.destinations = destinations;
    result.trackingParams = trackingParams;
    result.redirectParams = redirectParams;
    result.warnings = warnings;
    result.risk = { level: level, score: score, reasons: reasons };
    result.normalized = url.href;
    return result;
  }

  var api = { analyzeUrl: analyzeUrl, TRACKING_KEYS: TRACKING_KEYS, REDIRECT_KEYS: REDIRECT_KEYS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.ControllaLinkAnalyzer = api;
})(typeof window !== 'undefined' ? window : (typeof global !== 'undefined' ? global : this));
