const outVerify = document.getElementById('outVerify');
const outLogin = document.getElementById('outLogin');

let lastProof = null;
let lastLogin = null;

function setOut(el, v) {
  el.textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 2);
}

async function verify() {
  setOut(outVerify, 'Working...');
  lastProof = null;
  const res = await window.idcaptcha.verify();
  lastProof = res;
  setOut(outVerify, res);
}

async function verifyTrusted() {
  setOut(outVerify, 'Working...');
  lastProof = null;
  const res = await window.idcaptcha.verify({ requireTrustedDevice: true });
  lastProof = res;
  setOut(outVerify, res);
}

async function verifyOnServer() {
  if (!lastProof?.token) {
    setOut(outVerify, 'Run Verify first');
    return;
  }
  setOut(outVerify, 'Verifying via IdP...');
  const resp = await fetch('http://localhost:3000/api/token/verify', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ siteKey: 'demo', token: lastProof.token }),
  });
  const json = await resp.json();
  setOut(outVerify, json);
}

async function login() {
  setOut(outLogin, 'Working...');
  lastLogin = null;
  const res = await window.idcaptcha.login({
    scopes: ['openid', 'profile', 'email'],
    prompt: 'consent',
  });
  lastLogin = res;
  setOut(outLogin, res);
}

async function loginTrusted() {
  setOut(outLogin, 'Working...');
  lastLogin = null;
  const res = await window.idcaptcha.login({
    scopes: ['openid', 'profile', 'email'],
    prompt: 'consent',
    requireTrustedDevice: true,
  });
  lastLogin = res;
  setOut(outLogin, res);
}

async function userinfo() {
  if (!lastLogin?.accessToken) {
    setOut(outLogin, 'Run Continue with IdCaptcha first');
    return;
  }
  setOut(outLogin, 'Calling /api/oidc/userinfo ...');
  const resp = await fetch('http://localhost:3000/api/oidc/userinfo', {
    headers: { authorization: `Bearer ${lastLogin.accessToken}` },
  });
  const json = await resp.json();
  setOut(outLogin, { ...lastLogin, userinfo: json });
}

document.getElementById('btnVerify').addEventListener('click', () => {
  verify().catch((e) => setOut(outVerify, String(e?.message ?? e)));
});

document.getElementById('btnVerifyTrusted').addEventListener('click', () => {
  verifyTrusted().catch((e) => setOut(outVerify, String(e?.message ?? e)));
});

document.getElementById('btnVerifyServer').addEventListener('click', () => {
  verifyOnServer().catch((e) => setOut(outVerify, String(e?.message ?? e)));
});

document.getElementById('btnLogin').addEventListener('click', () => {
  login().catch((e) => setOut(outLogin, String(e?.message ?? e)));
});

document.getElementById('btnLoginTrusted').addEventListener('click', () => {
  loginTrusted().catch((e) => setOut(outLogin, String(e?.message ?? e)));
});

document.getElementById('btnUserinfo').addEventListener('click', () => {
  userinfo().catch((e) => setOut(outLogin, String(e?.message ?? e)));
});
