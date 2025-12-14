(function () {
  function currentScript() {
    var scripts = document.getElementsByTagName('script');
    return scripts[scripts.length - 1];
  }

  function openPopup(url) {
    var w = 420;
    var h = 640;
    var y = window.top.outerHeight / 2 + window.top.screenY - h / 2;
    var x = window.top.outerWidth / 2 + window.top.screenX - w / 2;
    return window.open(url, 'idcaptcha', 'toolbar=no, location=no, directories=no, status=no, menubar=no, scrollbars=yes, resizable=yes, copyhistory=no, width=' + w + ', height=' + h + ', top=' + y + ', left=' + x);
  }

  function createClient(config) {
    var idpOrigin = config.idpOrigin;
    var siteKey = config.siteKey;
    var defaultAutorun = !!config.autorun;
    var defaultForceExplicit = !!config.forceExplicit;
    var defaultDebug = !!config.debug;

    function buildPopupUrl(params) {
      var origin = window.location.origin;
      var url = idpOrigin + '/popup?siteKey=' + encodeURIComponent(siteKey) + '&origin=' + encodeURIComponent(origin);
      if (params && params.flow) {
        url += '&flow=' + encodeURIComponent(params.flow);
      }
      if (params && params.requireTrustedDevice) {
        url += '&requireTrustedDevice=1';
      }
      if (params && params.autorun) {
        url += '&autorun=1';
      }
      if (params && params.forceExplicit) {
        url += '&forceExplicit=1';
      }
      if (params && params.debug) {
        url += '&debug=1';
      }
      if (params && params.scopes && params.scopes.length) {
        url += '&scopes=' + encodeURIComponent(params.scopes.join(','));
      }
      if (params && params.prompt) {
        url += '&prompt=' + encodeURIComponent(params.prompt);
      }
      return url;
    }

    function verify(opts) {
      opts = opts || {};
      if (!siteKey) {
        return Promise.reject(new Error('idcaptcha: missing siteKey (set data-sitekey)'));
      }

      var autorun = (opts.autorun === undefined || opts.autorun === null) ? defaultAutorun : !!opts.autorun;
      var forceExplicit = (opts.forceExplicit === undefined || opts.forceExplicit === null) ? defaultForceExplicit : !!opts.forceExplicit;
      var debug = (opts.debug === undefined || opts.debug === null) ? defaultDebug : !!opts.debug;

      var popupUrl = buildPopupUrl({
        flow: 'verify',
        requireTrustedDevice: !!opts.requireTrustedDevice,
        autorun: autorun,
        forceExplicit: forceExplicit,
        debug: debug,
      });

      return new Promise(function (resolve, reject) {
        var win = null;
        var timeoutMs = typeof opts.timeoutMs === 'number' ? opts.timeoutMs : 120000;
        var timeout = setTimeout(function () {
          cleanup();
          reject(new Error('idcaptcha: timeout'));
        }, timeoutMs);

        function onMessage(ev) {
          if (ev.origin !== idpOrigin) {
            return;
          }

          if (win && ev.source !== win) {
            return;
          }

          var data = ev.data;
          if (!data || data.type !== 'idcaptcha:result') {
            return;
          }

          if (data.siteKey !== siteKey) {
            cleanup();
            reject(new Error('idcaptcha: siteKey mismatch'));
            return;
          }

          cleanup();
          if (data.ok) {
            resolve({ token: data.token, address: data.address });
          } else {
            reject(new Error(data.error || 'idcaptcha: failed'));
          }
        }

        function cleanup() {
          clearTimeout(timeout);
          window.removeEventListener('message', onMessage);
        }

        window.addEventListener('message', onMessage);
        win = openPopup(popupUrl);
        if (!win) {
          cleanup();
          reject(new Error('idcaptcha: popup blocked'));
        }
      });
    }

    function login(opts) {
      opts = opts || {};
      if (!siteKey) {
        return Promise.reject(new Error('idcaptcha: missing siteKey (set data-sitekey)'));
      }

      var autorun = (opts.autorun === undefined || opts.autorun === null) ? defaultAutorun : !!opts.autorun;
      var forceExplicit = (opts.forceExplicit === undefined || opts.forceExplicit === null) ? defaultForceExplicit : !!opts.forceExplicit;
      var debug = (opts.debug === undefined || opts.debug === null) ? defaultDebug : !!opts.debug;

      var scopes = Array.isArray(opts.scopes) ? opts.scopes : ['openid'];
      var prompt = opts.prompt || 'consent';
      var popupUrl = buildPopupUrl({
        flow: 'login',
        scopes: scopes,
        prompt: prompt,
        requireTrustedDevice: !!opts.requireTrustedDevice,
        autorun: autorun,
        forceExplicit: forceExplicit,
        debug: debug,
      });

      return new Promise(function (resolve, reject) {
        var win = null;
        var timeoutMs = typeof opts.timeoutMs === 'number' ? opts.timeoutMs : 120000;
        var timeout = setTimeout(function () {
          cleanup();
          reject(new Error('idcaptcha: timeout'));
        }, timeoutMs);

        function onMessage(ev) {
          if (ev.origin !== idpOrigin) {
            return;
          }

          if (win && ev.source !== win) {
            return;
          }

          var data = ev.data;
          if (!data || data.type !== 'idcaptcha:result') {
            return;
          }

          if (data.siteKey !== siteKey) {
            cleanup();
            reject(new Error('idcaptcha: siteKey mismatch'));
            return;
          }

          cleanup();
          if (data.ok) {
            resolve({ address: data.address, idToken: data.idToken, accessToken: data.accessToken });
          } else {
            reject(new Error(data.error || 'idcaptcha: failed'));
          }
        }

        function cleanup() {
          clearTimeout(timeout);
          window.removeEventListener('message', onMessage);
        }

        window.addEventListener('message', onMessage);
        win = openPopup(popupUrl);
        if (!win) {
          cleanup();
          reject(new Error('idcaptcha: popup blocked'));
        }
      });
    }

    function run(opts) {
      opts = opts || {};
      var mode = String(opts.mode || '').toLowerCase();
      if (mode === 'login') {
        return login(opts);
      }
      return verify(opts);
    }

    return { verify: verify, login: login, run: run };
  }

  var s = currentScript();
  var siteKey = s && s.getAttribute('data-sitekey');
  var idpOrigin = s && s.getAttribute('data-idp') || 'http://localhost:3000';
  var autorun = (s && (s.getAttribute('data-autorun') === '1' || s.getAttribute('data-autorun') === 'true')) || false;
  var forceExplicit = (s && (s.getAttribute('data-forceexplicit') === '1' || s.getAttribute('data-forceexplicit') === 'true')) || false;
  var debug = (s && (s.getAttribute('data-debug') === '1' || s.getAttribute('data-debug') === 'true')) || false;

  window.idcaptcha = createClient({ idpOrigin: idpOrigin, siteKey: siteKey, autorun: autorun, forceExplicit: forceExplicit, debug: debug });
})();
