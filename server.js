import express from 'express';
import session from 'express-session';
import crypto from 'node:crypto';
import 'dotenv/config';

const {
  OKTA_ISSUER,
  OKTA_CLIENT_ID,
  OKTA_CLIENT_SECRET,
  OKTA_REDIRECT_URI,
  OKTA_POST_LOGOUT_REDIRECT_URI,
  STEPUP_ACR = 'urn:okta:loa:2fa:any',
  PORT = 3000,
  SESSION_SECRET = 'change-me',
} = process.env;

for (const [k, v] of Object.entries({ OKTA_ISSUER, OKTA_CLIENT_ID, OKTA_CLIENT_SECRET, OKTA_REDIRECT_URI, OKTA_POST_LOGOUT_REDIRECT_URI })) {
  if (!v) {
    console.error(`Missing required env var: ${k}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
}

const ISSUER = OKTA_ISSUER.replace(/\/$/, '');
const AUTHZ_URL  = `${ISSUER}/v1/authorize`;
const TOKEN_URL  = `${ISSUER}/v1/token`;
const LOGOUT_URL = `${ISSUER}/v1/logout`;

const app = express();
app.use(express.static('public'));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax' },
}));

// --- helpers ---

function randomToken(bytes = 16) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function decodeJwt(jwt) {
  if (!jwt) return null;
  try {
    const [, payload] = jwt.split('.');
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function buildAuthorizeUrl({ session, stepUp = false }) {
  const state = randomToken();
  const nonce = randomToken();

  session.oauthState = state;
  session.oauthNonce = nonce;

  const params = new URLSearchParams({
    client_id: OKTA_CLIENT_ID,
    response_type: 'code',
    scope: 'openid profile email',
    redirect_uri: OKTA_REDIRECT_URI,
    state,
    nonce,
  });

  if (stepUp) {
    params.set('acr_values', STEPUP_ACR);
    params.set('prompt', "login");
  }

  return `${AUTHZ_URL}?${params.toString()}`;
}

async function exchangeCodeForTokens({ code }) {
  const basic = Buffer.from(`${OKTA_CLIENT_ID}:${OKTA_CLIENT_SECRET}`).toString('base64');
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: OKTA_REDIRECT_URI,
  });
  const res = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: {
      'Authorization': `Basic ${basic}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'application/json',
    },
    body,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Token exchange failed: ${res.status} ${text}`);
  }
  return res.json();
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function acrBadge(acr) {
  if (!acr) return `<span class="acr-badge none">acr: (none)</span>`;
  const cls = acr === STEPUP_ACR ? 'high' : 'low';
  return `<span class="acr-badge ${cls}">acr: ${escapeHtml(acr)}</span>`;
}

function layout({ title, body }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
<main>
${body}
</main>
</body>
</html>`;
}

// --- views ---

function renderLoggedOut() {
  return layout({
    title: 'Okta Step-Up Auth Demo',
    body: `
<header>
  <h1>Okta Step-Up Auth Demo</h1>
</header>
<div class="panel">
  <p>Click below to start the OIDC authorization-code flow.</p>
  <a class="btn" href="/login">Login with Okta</a>
</div>
<p class="muted">After you log in you can submit a transfer — step-up MFA (<code>acr_values=${escapeHtml(STEPUP_ACR)}</code>) is required before it completes.</p>
`,
  });
}

function renderHome({ idClaims, accessClaims, successAmount = null }) {
  const acr = accessClaims?.acr;

  return layout({
    title: 'Okta Step-Up Auth Demo',
    body: `
<header>
  <h1>Okta Step-Up Auth Demo</h1>
  <div class="row">
    ${acrBadge(acr)}
    <a class="btn secondary" href="/logout">Logout</a>
  </div>
</header>

<div class="panel">
  <h2>Transfer</h2>
  <form class="transfer-form" id="transferForm" method="POST" action="/transfer">
    <input class="amount-input" type="number" name="amount" placeholder="Amount" min="0.01" step="0.01" required>
    <button class="btn" type="submit">Submit</button>
  </form>
</div>

<div class="panel">
  <h2>ID Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(idClaims, null, 2))}</pre>
</div>

<div class="panel">
  <h2>Access Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(accessClaims, null, 2))}</pre>
</div>

<div class="modal-overlay" id="successModal"${successAmount != null ? ' style="display:flex"' : ''}>
  <div class="modal">
    <div class="modal-icon">&#10003;</div>
    <h2>Transfer Successful</h2>
    <p id="modalAmount">${successAmount != null ? '$' + escapeHtml(String(successAmount)) : ''}</p>
    <button class="btn" onclick="document.getElementById('successModal').style.display='none'">Done</button>
  </div>
</div>

<script>
document.getElementById('transferForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const amount = e.target.amount.value;

  const res = await fetch('/transfer', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ amount }),
  });
  if (!res.ok) return;
  const data = await res.json();

  if (!data.stepup) {
    showSuccess(amount);
    return;
  }

  const popup = window.open(data.url, 'stepup', 'width=480,height=640,popup=yes');
  if (!popup) {
    location.href = data.url;
    return;
  }

  window.addEventListener('message', function handler(e) {
    if (e.origin !== location.origin || e.data?.type !== 'stepup-done') return;
    window.removeEventListener('message', handler);
    fetch('/transfer/confirm', { headers: { Accept: 'application/json' } })
      .then(r => r.json())
      .then(d => showSuccess(d.amount));
  });
});

function showSuccess(amount) {
  document.getElementById('modalAmount').textContent = '$' + amount;
  document.getElementById('successModal').style.display = 'flex';
}
</script>
`,
  });
}

function renderPopupClose() {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>Step-up complete</title></head>
<body><script>
  if (window.opener) {
    window.opener.postMessage({ type: 'stepup-done' }, location.origin);
    window.close();
  } else {
    location.href = '/transfer/confirm';
  }
<\/script></body></html>`;
}

function renderError(message, detail) {
  return layout({
    title: 'Error',
    body: `
<header><h1>Something went wrong</h1></header>
<div class="panel">
  <p>${escapeHtml(message)}</p>
  ${detail ? `<pre>${escapeHtml(detail)}</pre>` : ''}
  <a class="btn secondary" href="/">Home</a>
</div>`,
  });
}

function triggerStepUp(req, res, returnTo) {
  req.session.pendingReturnTo = returnTo;
  res.redirect(buildAuthorizeUrl({ session: req.session, stepUp: true }));
}

// --- routes ---

app.get('/', (req, res) => {
  if (!req.session.id_token) {
    return res.send(renderLoggedOut());
  }
  const idClaims = decodeJwt(req.session.id_token);
  const accessClaims = decodeJwt(req.session.access_token);
  res.send(renderHome({ idClaims, accessClaims }));
});

app.get('/login', (req, res) => {
  const url = buildAuthorizeUrl({ session: req.session, stepUp: false });
  res.redirect(url);
});

app.post('/transfer', (req, res) => {
  if (!req.session.access_token) return res.status(401).json({ error: 'not logged in' });

  const amount = parseFloat(req.body.amount);
  if (!amount || amount <= 0) return res.status(400).json({ error: 'invalid amount' });

  req.session.pendingAmount = amount;
  req.session.isPopupFlow = true;
  
  const url = buildAuthorizeUrl({ session: req.session, stepUp: true });
  res.json({ stepup: true, url });
});

app.get('/transfer/confirm', (req, res) => {
  if (!req.session.access_token) return res.redirect('/login');

  const accessClaims = decodeJwt(req.session.access_token);
  if (accessClaims?.acr !== STEPUP_ACR) return triggerStepUp(req, res, '/transfer/confirm');

  const amount = req.session.pendingAmount;
  delete req.session.pendingAmount;
  if (!amount) return res.redirect('/');

  if (req.headers.accept?.includes('application/json')) {
    return res.json({ amount });
  }

  const idClaims = decodeJwt(req.session.id_token);
  res.send(renderHome({ idClaims, accessClaims, successAmount: amount }));
});

app.get('/callback', async (req, res) => {
  const { code, state, error, error_description } = req.query;

  if (error) {
    return res.status(400).send(renderError(`Okta returned error: ${error}`, error_description));
  }
  if (!code || !state) {
    return res.status(400).send(renderError('Missing code or state on callback'));
  }
  if (state !== req.session.oauthState) {
    return res.status(400).send(renderError('State mismatch — possible CSRF or stale session.'));
  }

  try {
    const tokens = await exchangeCodeForTokens({ code });

    req.session.id_token = tokens.id_token;
    req.session.access_token = tokens.access_token;
    if (tokens.refresh_token) req.session.refresh_token = tokens.refresh_token;

    delete req.session.oauthState;
    delete req.session.oauthNonce;

    const isPopup = req.session.isPopupFlow;
    delete req.session.isPopupFlow;

    if (isPopup) return res.send(renderPopupClose());

    const returnTo = req.session.pendingReturnTo;
    delete req.session.pendingReturnTo;
    res.redirect(returnTo || '/');
  } catch (err) {
    res.status(500).send(renderError('Token exchange failed', err.message));
  }
});

app.get('/logout', (req, res) => {
  const idTokenHint = req.session.id_token;
  const state = randomToken();

  req.session.destroy(() => {
    if (!idTokenHint) return res.redirect('/');

    const params = new URLSearchParams({
      id_token_hint: idTokenHint,
      post_logout_redirect_uri: OKTA_POST_LOGOUT_REDIRECT_URI,
      state,
    });
    res.redirect(`${LOGOUT_URL}?${params.toString()}`);
  });
});

app.listen(PORT, () => {
  console.log(`stepup-auth-demo listening on http://localhost:${PORT}`);
});
