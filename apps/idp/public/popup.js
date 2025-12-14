(function () {
  function qs(name) {
    var p = new URLSearchParams(window.location.search);
    return p.get(name);
  }

  function qsBool(name) {
    var v = qs(name);
    return v === '1' || v === 'true';
  }

  function dbgEnabled() {
    return qsBool('debug');
  }

  function dbg() {
    if (!dbgEnabled()) return;
    try {
      var args = Array.prototype.slice.call(arguments);
      args.unshift('[idcaptcha][popup]');
      console.log.apply(console, args);
    } catch (e0) {}
  }

  function setBranding(siteName, logoUrl, origin, theme) {
    var nameEl = document.getElementById('brandName');
    var metaEl = document.getElementById('brandMeta');
    var logoEl = document.getElementById('brandLogo');

    if (nameEl) nameEl.textContent = siteName ? String(siteName) : '';
    if (metaEl) metaEl.textContent = origin ? ('Signing in to ' + origin) : '';

    try {
      if (theme && theme.accent) {
        document.documentElement.style.setProperty('--idcaptcha-accent', String(theme.accent));
      }
      if (theme && theme.accentText) {
        document.documentElement.style.setProperty('--idcaptcha-accent-text', String(theme.accentText));
      }
    } catch (e0) {}

    if (logoEl) {
      if (logoUrl) {
        logoEl.src = String(logoUrl);
        logoEl.style.display = 'block';
      } else {
        logoEl.style.display = 'none';
      }
    }
  }

  function getStoredGeoSeed() {
    try {
      return window.localStorage.getItem('idcaptcha:geoSeed') || '';
    } catch (e0) {
      return '';
    }
  }

  function storeGeoSeed(v) {
    try {
      if (v) {
        window.localStorage.setItem('idcaptcha:geoSeed', String(v));
      }
    } catch (e0) {}
  }

  function bytesToBase64Url(bytes) {
    var str = '';
    for (var i = 0; i < bytes.length; i++) {
      str += String.fromCharCode(bytes[i]);
    }
    var b64 = btoa(str);
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBytes(b64url) {
    var padding = '='.repeat((4 - (b64url.length % 4)) % 4);
    var base64 = (b64url + padding).replace(/-/g, '+').replace(/_/g, '/');
    var str = atob(base64);
    var bytes = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) {
      bytes[i] = str.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      if (h.length === 1) h = '0' + h;
      out += h;
    }
    return out;
  }

  async function sha256Bytes(bytes) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('crypto.subtle not available');
    }
    var buf = await window.crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(buf);
  }

  async function hmacSha256Hex(keyBytes, msg) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('crypto.subtle not available');
    }
    var key = await window.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: 'SHA-256' } },
      false,
      ['sign']
    );
    var enc = new TextEncoder();
    var sig = await window.crypto.subtle.sign('HMAC', key, enc.encode(String(msg)));
    return bytesToHex(new Uint8Array(sig));
  }

  function makeXorshift32(seedU32) {
    var x = seedU32 >>> 0;
    return function () {
      x ^= (x << 13) >>> 0;
      x ^= (x >>> 17) >>> 0;
      x ^= (x << 5) >>> 0;
      return (x >>> 0) / 4294967296;
    };
  }

  async function ensureGeoSeed() {
    var existing = getStoredGeoSeed();
    if (existing) return existing;
    if (!window.crypto || !window.crypto.getRandomValues) {
      throw new Error('crypto.getRandomValues not available');
    }
    var bytes = new Uint8Array(32);
    window.crypto.getRandomValues(bytes);
    var seed = bytesToBase64Url(bytes);
    storeGeoSeed(seed);
    return seed;
  }

  function geoGridCell(lat, lon, km) {
    var latStep = km / 111.32;
    var latIdx = Math.floor((lat + 90) / latStep);

    var latMid = (latIdx + 0.5) * latStep - 90;
    var cosLat = Math.cos((latMid * Math.PI) / 180);
    if (!isFinite(cosLat) || cosLat < 0.05) cosLat = 0.05;
    var lonStep = km / (111.32 * cosLat);
    var lonIdx = Math.floor((lon + 180) / lonStep);

    return { latIdx: latIdx, lonIdx: lonIdx };
  }

  async function computeGeoToken(lat, lon) {
    var seed = await ensureGeoSeed();
    var seedBytes = base64UrlToBytes(seed);

    var c5 = geoGridCell(lat, lon, 5);
    var c10 = geoGridCell(lat, lon, 10);

    var g5 = await hmacSha256Hex(seedBytes, 'g5:' + c5.latIdx + ':' + c5.lonIdx);
    var g10 = await hmacSha256Hex(seedBytes, 'g10:' + c10.latIdx + ':' + c10.lonIdx);

    return { geoToken: 'v1.g5=' + g5 + '.g10=' + g10, geoEpoch: 0 };
  }

  async function getGeoIfEnabled(silentPolicy) {
    var cb = document.getElementById('silentReauth');
    var enabled = cb && cb.checked;
    if (!enabled) {
      return { geoToken: null, geoEpoch: null };
    }
    if (!navigator.geolocation || !navigator.geolocation.getCurrentPosition) {
      throw new Error('geolocation not supported');
    }

    var pos = await new Promise(function (resolve, reject) {
      navigator.geolocation.getCurrentPosition(resolve, reject, {
        enableHighAccuracy: false,
        timeout: 8000,
        maximumAge: 300000,
      });
    });

    var coords = pos && pos.coords ? pos.coords : null;
    if (!coords) throw new Error('geolocation failed');
    var token = await computeGeoToken(coords.latitude, coords.longitude);
    return token;
  }

  function renderSilentReauthControl(silentPolicy) {
    var host = document.getElementById('trustStep');
    if (!host) return;

    var existing = document.getElementById('silentReauth');
    if (existing) return;

    var policy = silentPolicy || {};

    var wrap = document.createElement('div');
    wrap.className = 'check';
    wrap.style.marginTop = '10px';

    var input = document.createElement('input');
    input.type = 'checkbox';
    input.id = 'silentReauth';

    var label = document.createElement('div');
    label.textContent = policy.requireGeo
      ? 'Enable silent reauth (requires location permission)'
      : 'Enable silent reauth (optional location permission)';

    wrap.appendChild(input);
    wrap.appendChild(label);
    host.appendChild(wrap);

    try {
      var k = 'idcaptcha:silentReauthEnabled:' + String(qs('siteKey') || '');
      var stored = window.localStorage.getItem(k);
      if (stored === '1' || stored === 'true') {
        input.checked = true;
      }
      input.addEventListener('change', function () {
        try {
          window.localStorage.setItem(k, input.checked ? '1' : '0');
        } catch (e0) {}
      });
    } catch (e1) {}
  }

  var hasRun = false;

  function credentialIdForStorage(cred) {
    try {
      if (cred && cred.rawId) {
        return bufferToBase64URLString(cred.rawId);
      }
    } catch (e0) {}
    try {
      if (cred && cred.id) {
        return String(cred.id);
      }
    } catch (e1) {}
    return '';
  }

  function getStoredPlatformCredentialId() {
    try {
      return window.localStorage.getItem('idcaptcha:platformCredentialId') || '';
    } catch (e0) {
      return '';
    }
  }

  function getStoredUsername() {
    try {
      return window.localStorage.getItem('idcaptcha:username') || '';
    } catch (e0) {
      return '';
    }
  }

  function storeUsername(v) {
    try {
      if (v) {
        window.localStorage.setItem('idcaptcha:username', String(v));
      }
    } catch (e0) {}
  }

  function storePlatformCredentialId(credId) {
    try {
      if (credId) {
        window.localStorage.setItem('idcaptcha:platformCredentialId', String(credId));
      }
    } catch (e0) {}
  }

  function setStatus(msg) {
    var el = document.getElementById('status');
    if (el) el.textContent = msg;
  }

  function setDetails(msg) {
    var el = document.getElementById('details');
    if (el) el.textContent = msg;
  }

  function setUsernameStatus(msg) {
    var el = document.getElementById('usernameStatus');
    if (el) el.textContent = msg ? String(msg) : '';
  }

  function getDesiredUsernameNorm() {
    var el = document.getElementById('username');
    var v = el ? String(el.value || '').trim() : '';
    if (!v) return '';
    v = v.replace(/\s+/g, '');
    v = v.replace(/@idcaptcha\.app$/i, '');
    v = v.toLowerCase();
    return v;
  }

  function setUsernameInput(usernameNorm) {
    var el = document.getElementById('username');
    if (!el) return;
    if (!usernameNorm) {
      el.value = '';
      return;
    }
    el.value = String(usernameNorm) + '@idcaptcha.app';
  }

  function setTitle(msg) {
    var el = document.getElementById('title');
    if (el) el.textContent = msg;
  }

  function setSubtitle(msg) {
    var el = document.getElementById('subtitle');
    if (el) el.textContent = msg;
  }

  function showLoginForm(show) {
    var el = document.getElementById('loginForm');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  function showTrustStep(show) {
    var el = document.getElementById('trustStep');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  function showFallback(show) {
    var el = document.getElementById('fallback');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  function showCameraBox(show) {
    var el = document.getElementById('cameraBox');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  function showAppBox(show) {
    var el = document.getElementById('appBox');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  var cameraStream = null;

  async function startCamera() {
    var video = document.getElementById('cameraVideo');
    if (!video || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      throw new Error('camera not supported');
    }

    if (cameraStream) {
      return;
    }

    cameraStream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    video.srcObject = cameraStream;
  }

  function stopCamera() {
    if (cameraStream && cameraStream.getTracks) {
      cameraStream.getTracks().forEach(function (t) {
        try { t.stop(); } catch (e0) {}
      });
    }
    cameraStream = null;
    var video = document.getElementById('cameraVideo');
    if (video) {
      try { video.srcObject = null; } catch (e1) {}
    }
  }

  function setTrustUi(args) {
    var cb = document.getElementById('trustDevice');
    var label = document.getElementById('trustLabel');
    var hint = document.getElementById('trustHint');

    var days = typeof args.days === 'number' && isFinite(args.days) ? args.days : 14;
    var required = !!args.required;
    var alreadyTrusted = !!args.alreadyTrusted;

    if (label) {
      label.textContent = required ? 'Trust this device (required by this site)' : 'Trust this device';
    }

    if (hint) {
      if (alreadyTrusted) {
        hint.textContent = 'This device is already trusted.';
      } else {
        hint.textContent = 'Trusted devices can sign in with less friction for ' + String(days) + ' days.';
      }
    }

    if (cb) {
      if (alreadyTrusted) {
        cb.checked = true;
        cb.disabled = true;
      } else if (required) {
        cb.checked = true;
        cb.disabled = true;
      } else {
        cb.checked = false;
        cb.disabled = false;
      }
    }
  }

  function parseScopes(v) {
    if (!v) return [];
    return v
      .split(',')
      .map(function (s) { return String(s || '').trim(); })
      .filter(Boolean);
  }

  function renderScopes(requested) {
    var holder = document.getElementById('scopeControls');
    if (!holder) return;

    holder.innerHTML = '';
    var fixed = { openid: true };

    function addFixed(label, id) {
      var wrap = document.createElement('div');
      wrap.className = 'check';
      var input = document.createElement('input');
      input.type = 'checkbox';
      input.checked = true;
      input.disabled = true;
      input.id = id;
      var text = document.createElement('div');
      text.textContent = label;
      wrap.appendChild(input);
      wrap.appendChild(text);
      holder.appendChild(wrap);
    }

    function addOptional(label, id, checked) {
      var wrap = document.createElement('div');
      wrap.className = 'check';
      var input = document.createElement('input');
      input.type = 'checkbox';
      input.checked = checked;
      input.id = id;
      var text = document.createElement('div');
      text.textContent = label;
      wrap.appendChild(input);
      wrap.appendChild(text);
      holder.appendChild(wrap);
    }

    addFixed('openid (required)', 'scope-openid');

    if (requested.indexOf('profile') !== -1) {
      addOptional('profile (name)', 'scope-profile', true);
    }
    if (requested.indexOf('email') !== -1) {
      addOptional('email', 'scope-email', true);
    }
  }

  function getSelectedScopes(requested) {
    var scopes = ['openid'];
    if (requested.indexOf('profile') !== -1) {
      var el1 = document.getElementById('scope-profile');
      if (el1 && el1.checked) scopes.push('profile');
    }
    if (requested.indexOf('email') !== -1) {
      var el2 = document.getElementById('scope-email');
      if (el2 && el2.checked) scopes.push('email');
    }
    return scopes;
  }

  function bufferToBase64URLString(buffer) {
    var bytes = new Uint8Array(buffer);
    var str = '';
    for (var i = 0; i < bytes.byteLength; i++) {
      str += String.fromCharCode(bytes[i]);
    }
    var b64 = btoa(str);
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64URLStringToBuffer(base64URLString) {
    var padding = '='.repeat((4 - (base64URLString.length % 4)) % 4);
    var base64 = (base64URLString + padding).replace(/-/g, '+').replace(/_/g, '/');
    var str = atob(base64);
    var bytes = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) {
      bytes[i] = str.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function publicKeyCredentialToJSON(pubKeyCred) {
    if (pubKeyCred instanceof Array) {
      return pubKeyCred.map(publicKeyCredentialToJSON);
    }

    if (pubKeyCred instanceof ArrayBuffer) {
      return bufferToBase64URLString(pubKeyCred);
    }

    if (pubKeyCred && typeof pubKeyCred === 'object') {
      var obj = {};
      for (var key in pubKeyCred) {
        obj[key] = publicKeyCredentialToJSON(pubKeyCred[key]);
      }
      return obj;
    }

    return pubKeyCred;
  }

  function preformatMakeCredReq(makeCredReq) {
    makeCredReq.challenge = base64URLStringToBuffer(makeCredReq.challenge);
    makeCredReq.user.id = base64URLStringToBuffer(makeCredReq.user.id);

    if (makeCredReq.excludeCredentials) {
      makeCredReq.excludeCredentials = makeCredReq.excludeCredentials.map(function (cred) {
        cred.id = base64URLStringToBuffer(cred.id);
        return cred;
      });
    }

    return makeCredReq;
  }

  function preformatGetAssertReq(getAssert) {
    getAssert.challenge = base64URLStringToBuffer(getAssert.challenge);

    if (getAssert.allowCredentials) {
      getAssert.allowCredentials = getAssert.allowCredentials.map(function (cred) {
        cred.id = base64URLStringToBuffer(cred.id);
        return cred;
      });
    }

    return getAssert;
  }

  function postResult(targetOrigin, msg) {
    try {
      if (window.opener && !window.opener.closed) {
        window.opener.postMessage(msg, targetOrigin);
      }
    } catch (e) {}
  }

  async function api(path, body) {
    var res = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body)
    });

    var json = await res.json().catch(function () { return null; });

    if (!res.ok) {
      var err = (json && (json.error || json.message)) || 'request failed';
      throw new Error(err);
    }

    return json;
  }

  function initUsernameHandlers() {
    var input = document.getElementById('username');
    if (!input) return;

    try {
      var existing = getStoredUsername();
      if (existing) {
        setUsernameInput(existing);
      }
    } catch (e0) {}

    var timer = null;
    input.addEventListener('input', function () {
      setUsernameStatus('');
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      timer = setTimeout(function () {
        var v = getDesiredUsernameNorm();
        if (!v) {
          setUsernameStatus('');
          return;
        }
        api('/api/username/check', { username: v })
          .then(function (r) {
            if (r && r.available) {
              setUsernameStatus('Available');
            } else if (r && r.taken) {
              setUsernameStatus('Taken');
            } else if (r && r.reserved) {
              setUsernameStatus('Temporarily reserved');
            } else {
              setUsernameStatus('Unavailable');
            }
          })
          .catch(function (e) {
            setUsernameStatus(String((e && e.message) || e));
          });
      }, 250);
    });
  }

  async function maybeClaimUsername(siteKey, origin, sessionToken, address) {
    var v = getDesiredUsernameNorm();
    if (!v) return;

    try {
      var existing = await fetch('/api/address/' + encodeURIComponent(address), { method: 'GET' })
        .then(function (r) { return r && r.ok ? r.json() : null; })
        .catch(function () { return null; });
      if (existing && existing.username) {
        storeUsername(String(existing.username).replace(/@idcaptcha\.app$/i, ''));
        setUsernameInput(String(existing.username).replace(/@idcaptcha\.app$/i, ''));
        setUsernameStatus('Using ' + existing.username);
        return;
      }
    } catch (e0) {}

    setUsernameStatus('Reserving...');
    var reservation = await api('/api/username/reserve', { username: v });

    setUsernameStatus('Claiming...');
    var claimed = await api('/api/username/claim', {
      siteKey: siteKey,
      origin: origin,
      sessionToken: sessionToken,
      username: v,
      reservationId: reservation.reservationId
    });

    if (claimed && claimed.username) {
      storeUsername(v);
      setUsernameInput(v);
      setUsernameStatus('Claimed ' + claimed.username);
    }
  }

  async function ensurePasskey(siteKey, origin) {
    setStatus('Preparing passkey...');

    var reg = await api('/api/webauthn/register/options', { siteKey: siteKey, origin: origin, debug: dbgEnabled() });
    var options = preformatMakeCredReq(reg.options);

    try {
      dbg('register.options', {
        authenticatorSelection: options && options.authenticatorSelection ? options.authenticatorSelection : null,
        attestation: options ? options.attestation : null,
        excludeCredentialsCount: options && options.excludeCredentials ? options.excludeCredentials.length : 0,
      });
    } catch (e0) {}

    setStatus('Creating passkey...');
    var cred = await navigator.credentials.create({ publicKey: options });

    try {
      dbg('register.credential', {
        id: cred && cred.id ? cred.id : null,
        authenticatorAttachment: cred && cred.authenticatorAttachment ? cred.authenticatorAttachment : null,
        storedIdPrefix: credentialIdForStorage(cred).slice(0, 12),
      });
    } catch (e1) {}

    try {
      var cid = credentialIdForStorage(cred);
      if (cid) {
        storePlatformCredentialId(cid);
      }
    } catch (e0) {}

    var att = publicKeyCredentialToJSON(cred);
    var verified = await api('/api/webauthn/register/verify', { siteKey: siteKey, origin: origin, response: att, debug: dbgEnabled() });

    try {
      dbg('register.verified', verified);
    } catch (e2) {}

    return verified.address;
  }

  async function authenticate(siteKey, origin, requireTrustedDevice) {
    setStatus('Requesting verification...');

    var geo = { geoToken: null, geoEpoch: null };
    try {
      geo = await getGeoIfEnabled(window.__idcaptchaSilentPolicy || null);
    } catch (e0) {
      try {
        dbg('geo.fail', String((e0 && e0.message) || e0));
      } catch (e1) {}
    }

    try {
      setStatus('Checking session...');
      var refreshed = await api('/api/session/refresh', {
        siteKey: siteKey,
        origin: origin,
        requireTrustedDevice: !!requireTrustedDevice,
        geoToken: geo.geoToken || undefined,
        geoEpoch: geo.geoEpoch || undefined,
      });
      if (refreshed && refreshed.ok && refreshed.token) {
        try {
          dbg('refresh.ok', { address: refreshed.address, trusted: refreshed.trusted });
        } catch (e0) {}
        return refreshed;
      }
    } catch (e0) {
      try {
        dbg('refresh.fail', String((e0 && e0.message) || e0));
      } catch (e1) {}
    }

    var storedPlatformCredId = getStoredPlatformCredentialId();
    var auth = await api('/api/webauthn/auth/options', {
      siteKey: siteKey,
      origin: origin,
      preferInternal: true,
      credentialIdHint: storedPlatformCredId || undefined,
      debug: dbgEnabled(),
    });
    var options = preformatGetAssertReq(auth.options);

    try {
      dbg('auth.options', {
        userVerification: options ? options.userVerification : null,
        allowCredentialsCount: options && options.allowCredentials ? options.allowCredentials.length : 0,
        storedPlatformCredIdPrefix: storedPlatformCredId ? storedPlatformCredId.slice(0, 12) : null,
      });
      if (options && options.allowCredentials && options.allowCredentials[0]) {
        dbg('auth.allowCredential0', {
          type: options.allowCredentials[0].type,
          transports: options.allowCredentials[0].transports,
        });
      }
    } catch (e3) {}

    if ((!options.allowCredentials || !options.allowCredentials.length) && storedPlatformCredId) {
      try {
        options.allowCredentials = [
          {
            type: 'public-key',
            id: base64URLStringToBuffer(storedPlatformCredId),
            transports: ['internal'],
          },
        ];
      } catch (e0) {}
    }

    setStatus('Verifying...');
    var cred = await navigator.credentials.get({ publicKey: options });

    try {
      dbg('auth.credential', {
        id: cred && cred.id ? cred.id : null,
        authenticatorAttachment: cred && cred.authenticatorAttachment ? cred.authenticatorAttachment : null,
        storedIdPrefix: credentialIdForStorage(cred).slice(0, 12),
      });
    } catch (e4) {}
    try {
      var cid1 = credentialIdForStorage(cred);
      if (cid1) {
        storePlatformCredentialId(cid1);
      }
    } catch (e3) {}

    var ass = publicKeyCredentialToJSON(cred);
    var verified = await api('/api/webauthn/auth/verify', {
      siteKey: siteKey,
      origin: origin,
      response: ass,
      requireTrustedDevice: !!requireTrustedDevice,
      geoToken: geo.geoToken || undefined,
      geoEpoch: geo.geoEpoch || undefined,
      debug: dbgEnabled(),
    });

    try {
      dbg('auth.verified', verified);
    } catch (e5) {}

    return verified;
  }

  async function run() {
    if (hasRun) {
      return;
    }

    var siteKey = qs('siteKey');
    var origin = qs('origin');
    var flow = qs('flow') || 'verify';
    var requestedScopes = parseScopes(qs('scopes'));
    var prompt = qs('prompt') || '';
    var requireTrustedDevice = qsBool('requireTrustedDevice');
    var autorun = qsBool('autorun');
    var forceExplicit = qsBool('forceExplicit');
    var trustedDays = 14;

    if (!siteKey || !origin) {
      setStatus('Missing parameters');
      setDetails('Required: siteKey, origin');
      return;
    }

    if (dbgEnabled()) {
      dbg('env', {
        ua: navigator.userAgent,
        siteKey: siteKey,
        origin: origin,
        flow: flow,
        requireTrustedDevice: requireTrustedDevice,
        storedPlatformCredIdPrefix: (getStoredPlatformCredentialId() || '').slice(0, 12) || null,
      });

      try {
        if (window.PublicKeyCredential && window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
          window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(function (v) {
            dbg('uvpaa', v);
          });
        }
      } catch (e0) {}
    }

    hasRun = true;

    setDetails('Site key: ' + siteKey);

    try {
      var cfgRes = await fetch('/api/site/config?siteKey=' + encodeURIComponent(siteKey), { method: 'GET' });
      if (cfgRes && cfgRes.ok) {
        var cfg = await cfgRes.json().catch(function () { return null; });
        if (cfg) {
          setBranding(cfg.name || siteKey, cfg.logoUrl, origin, cfg.theme);
          if (cfg.policy && typeof cfg.policy.trustedDeviceDays === 'number') {
            trustedDays = cfg.policy.trustedDeviceDays;
          }
          if (cfg.policy && cfg.policy.silentReauth) {
            window.__idcaptchaSilentPolicy = cfg.policy.silentReauth;
          } else {
            window.__idcaptchaSilentPolicy = null;
          }
        }
      }
    } catch (e0) {
      setBranding(siteKey, null, origin, null);
      window.__idcaptchaSilentPolicy = null;
    }

    renderSilentReauthControl(window.__idcaptchaSilentPolicy || null);

    showTrustStep(true);
    setTrustUi({ days: trustedDays, required: requireTrustedDevice, alreadyTrusted: false });

    showFallback(false);
    showCameraBox(false);
    showAppBox(false);

    if (flow === 'login') {
      setTitle('Continue with IdCaptcha');
      setSubtitle('A passkey signs you in. Share profile details only if you want.');
      showLoginForm(true);
      renderScopes(requestedScopes);
      initUsernameHandlers();
    } else {
      setTitle('Verify you’re human');
      setSubtitle('This uses a passkey on this device. No email. No password.');
      showLoginForm(false);
    }

    try {
      if (!window.PublicKeyCredential) {
        setStatus('Passkeys not supported on this device/browser');
        showTrustStep(false);
        showFallback(true);
        return;
      }

      try {
        var verified = await authenticate(siteKey, origin, requireTrustedDevice);

        var geo = { geoToken: null, geoEpoch: null };
        try {
          geo = await getGeoIfEnabled(window.__idcaptchaSilentPolicy || null);
        } catch (e0) {
          try {
            dbg('geo.fail', String((e0 && e0.message) || e0));
          } catch (e1) {}
        }

        setTrustUi({ days: trustedDays, required: requireTrustedDevice, alreadyTrusted: !!verified.trusted });

        var trustCb = document.getElementById('trustDevice');
        var wantTrust = requireTrustedDevice || (trustCb && trustCb.checked);
        if (wantTrust && !verified.trusted) {
          setStatus('Trusting this device...');
          var silentCb = document.getElementById('silentReauth');
          var silentReauthEnabled = !!(silentCb && silentCb.checked && geo.geoToken);
          await api('/api/device/trust', {
            siteKey: siteKey,
            sessionToken: verified.token,
            silentReauthEnabled: silentReauthEnabled,
            geoToken: geo.geoToken || undefined,
            geoEpoch: geo.geoEpoch || undefined,
          });
        }

        if (flow === 'login') {
          try {
            await maybeClaimUsername(siteKey, origin, verified.token, verified.address);
          } catch (e0) {
            setUsernameStatus(String((e0 && e0.message) || e0));
          }
          setStatus('Finalizing sign-in...');
          var scopes = getSelectedScopes(requestedScopes);
          var allowProfile = scopes.indexOf('profile') !== -1;
          var allowEmail = scopes.indexOf('email') !== -1;
          var profile = {};
          if (allowProfile) {
            profile.officialName = (document.getElementById('name') && document.getElementById('name').value) || '';
            profile.displayName = (document.getElementById('displayName') && document.getElementById('displayName').value) || '';
            profile.alternateNames = [
              (document.getElementById('alt1') && document.getElementById('alt1').value) || '',
              (document.getElementById('alt2') && document.getElementById('alt2').value) || '',
              (document.getElementById('alt3') && document.getElementById('alt3').value) || ''
            ];
            profile.birthdate = (document.getElementById('birthdate') && document.getElementById('birthdate').value) || '';
            profile.gender = (document.getElementById('gender') && document.getElementById('gender').value) || '';
            profile.bio = (document.getElementById('bio') && document.getElementById('bio').value) || '';
            profile.pictureUrl = (document.getElementById('pictureUrl') && document.getElementById('pictureUrl').value) || '';
          }
          if (allowEmail) {
            profile.email = (document.getElementById('email') && document.getElementById('email').value) || '';
          }

          var issued = await api('/api/oidc/issue', {
            siteKey: siteKey,
            origin: origin,
            sessionToken: verified.token,
            scopes: scopes,
            requireTrustedDevice: !!requireTrustedDevice,
            geoToken: (geo && geo.geoToken) ? geo.geoToken : undefined,
            geoEpoch: (geo && geo.geoEpoch) ? geo.geoEpoch : undefined,
            profile: profile
          });

          postResult(origin, {
            type: 'idcaptcha:result',
            flow: 'login',
            siteKey: siteKey,
            ok: true,
            address: issued.address,
            idToken: issued.idToken,
            accessToken: issued.accessToken
          });
        } else {
          setStatus('Issuing proof...');
          var proof = await api('/api/proof/issue', {
            siteKey: siteKey,
            origin: origin,
            sessionToken: verified.token,
            requireTrustedDevice: !!requireTrustedDevice,
            geoToken: (geo && geo.geoToken) ? geo.geoToken : undefined,
            geoEpoch: (geo && geo.geoEpoch) ? geo.geoEpoch : undefined,
          });
          postResult(origin, { type: 'idcaptcha:result', flow: 'verify', siteKey: siteKey, ok: true, token: proof.token, address: proof.address });
        }

        setStatus('Done');
        setTimeout(function () { window.close(); }, 300);
        return;
      } catch (e1) {
        var msg = String((e1 && e1.message) || e1);
        if (msg.toLowerCase().indexOf('unknown credential') === -1 && msg.toLowerCase().indexOf('no credentials') === -1) {
          throw e1;
        }
      }

      await ensurePasskey(siteKey, origin);

      var verified2 = await authenticate(siteKey, origin, requireTrustedDevice);

      var geo2 = { geoToken: null, geoEpoch: null };
      try {
        geo2 = await getGeoIfEnabled(window.__idcaptchaSilentPolicy || null);
      } catch (e0) {
        try {
          dbg('geo.fail', String((e0 && e0.message) || e0));
        } catch (e1) {}
      }

      setTrustUi({ days: trustedDays, required: requireTrustedDevice, alreadyTrusted: !!verified2.trusted });

      var trustCb2 = document.getElementById('trustDevice');
      var wantTrust2 = requireTrustedDevice || (trustCb2 && trustCb2.checked);
      if (wantTrust2 && !verified2.trusted) {
        setStatus('Trusting this device...');
        var silentCb2 = document.getElementById('silentReauth');
        var silentReauthEnabled2 = !!(silentCb2 && silentCb2.checked && geo2.geoToken);
        await api('/api/device/trust', {
          siteKey: siteKey,
          sessionToken: verified2.token,
          silentReauthEnabled: silentReauthEnabled2,
          geoToken: geo2.geoToken || undefined,
          geoEpoch: geo2.geoEpoch || undefined,
        });
      }

      if (flow === 'login') {
        try {
          await maybeClaimUsername(siteKey, origin, verified2.token, verified2.address);
        } catch (e0) {
          setUsernameStatus(String((e0 && e0.message) || e0));
        }
        setStatus('Finalizing sign-in...');
        var scopes2 = getSelectedScopes(requestedScopes);
        var allowProfile2 = scopes2.indexOf('profile') !== -1;
        var allowEmail2 = scopes2.indexOf('email') !== -1;
        var profile2 = {};
        if (allowProfile2) {
          profile2.officialName = (document.getElementById('name') && document.getElementById('name').value) || '';
          profile2.displayName = (document.getElementById('displayName') && document.getElementById('displayName').value) || '';
          profile2.alternateNames = [
            (document.getElementById('alt1') && document.getElementById('alt1').value) || '',
            (document.getElementById('alt2') && document.getElementById('alt2').value) || '',
            (document.getElementById('alt3') && document.getElementById('alt3').value) || ''
          ];
          profile2.birthdate = (document.getElementById('birthdate') && document.getElementById('birthdate').value) || '';
          profile2.gender = (document.getElementById('gender') && document.getElementById('gender').value) || '';
          profile2.bio = (document.getElementById('bio') && document.getElementById('bio').value) || '';
          profile2.pictureUrl = (document.getElementById('pictureUrl') && document.getElementById('pictureUrl').value) || '';
        }
        if (allowEmail2) {
          profile2.email = (document.getElementById('email') && document.getElementById('email').value) || '';
        }

        var issued2 = await api('/api/oidc/issue', {
          siteKey: siteKey,
          origin: origin,
          sessionToken: verified2.token,
          scopes: scopes2,
          requireTrustedDevice: !!requireTrustedDevice,
          geoToken: (geo2 && geo2.geoToken) ? geo2.geoToken : undefined,
          geoEpoch: (geo2 && geo2.geoEpoch) ? geo2.geoEpoch : undefined,
          profile: profile2
        });

        postResult(origin, {
          type: 'idcaptcha:result',
          flow: 'login',
          siteKey: siteKey,
          ok: true,
          address: issued2.address,
          idToken: issued2.idToken,
          accessToken: issued2.accessToken
        });
      } else {
        setStatus('Issuing proof...');
        var proof2 = await api('/api/proof/issue', {
          siteKey: siteKey,
          origin: origin,
          sessionToken: verified2.token,
          requireTrustedDevice: !!requireTrustedDevice,
          geoToken: (geo2 && geo2.geoToken) ? geo2.geoToken : undefined,
          geoEpoch: (geo2 && geo2.geoEpoch) ? geo2.geoEpoch : undefined,
        });
        postResult(origin, { type: 'idcaptcha:result', flow: 'verify', siteKey: siteKey, ok: true, token: proof2.token, address: proof2.address });
      }

      setStatus('Done');
      setTimeout(function () { window.close(); }, 300);
    } catch (err) {
      var msg2 = String((err && err.message) || err);
      setStatus(msg2);
      postResult(origin, { type: 'idcaptcha:result', siteKey: siteKey, ok: false, error: msg2 });
    }
  }

  function initFallbackHandlers() {
    var btnCam = document.getElementById('fallbackCamera');
    if (btnCam) {
      btnCam.addEventListener('click', function () {
        showCameraBox(true);
        showAppBox(false);
        setStatus('Starting camera...');
        startCamera()
          .then(function () { setStatus('Camera on.'); })
          .catch(function (e) { setStatus(String((e && e.message) || e)); });
      });
    }

    var btnApp = document.getElementById('fallbackApp');
    if (btnApp) {
      btnApp.addEventListener('click', function () {
        stopCamera();
        showCameraBox(false);
        showAppBox(true);
        setStatus('Enter code from the IdCaptcha mobile app');
      });
    }

    var cameraDone = document.getElementById('cameraDone');
    if (cameraDone) {
      cameraDone.addEventListener('click', function () {
        stopCamera();
        setStatus('Presence check completed locally.');
      });
    }

    var appSubmit = document.getElementById('appSubmit');
    if (appSubmit) {
      appSubmit.addEventListener('click', function () {
        var siteKey = qs('siteKey');
        var origin = qs('origin');
        var flow = qs('flow') || 'verify';
        var codeEl = document.getElementById('appCode');
        var code = codeEl ? String(codeEl.value || '').trim() : '';
        if (!siteKey || !origin) {
          setStatus('Missing parameters');
          return;
        }
        if (!code) {
          setStatus('Enter a code');
          return;
        }

        setStatus('Submitting code...');
        api('/api/fallback/app/verify', { siteKey: siteKey, origin: origin, flow: flow, code: code })
          .then(function () {
            setStatus('Done');
          })
          .catch(function (e) {
            setStatus(String((e && e.message) || e));
          });
      });
    }
  }

  var btn = document.getElementById('continue');
  if (btn) {
    btn.addEventListener('click', function () {
      run();
    });
  }

  var cancel = document.getElementById('cancel');
  if (cancel) {
    cancel.addEventListener('click', function () {
      var siteKey = qs('siteKey');
      var origin = qs('origin');
      if (siteKey && origin) {
        postResult(origin, { type: 'idcaptcha:result', siteKey: siteKey, ok: false, error: 'cancelled' });
      }
      window.close();
    });
  }

  initFallbackHandlers();

  var autorun = qsBool('autorun');
  var forceExplicit = qsBool('forceExplicit');

  if (autorun && !forceExplicit) {
    var canAuto = false;
    try {
      canAuto = !!(navigator.userActivation && navigator.userActivation.isActive);
    } catch (e0) {}

    if (canAuto) {
      setStatus('Starting...');
      run();
    } else {
      setStatus('Click Continue to use this device passkey');
    }
  } else {
    setStatus('Ready');
  }
})();
