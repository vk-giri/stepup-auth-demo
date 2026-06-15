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
<p class="muted">After you log in this page will display your decoded ID and access tokens, and a button that triggers a step-up (MFA) authentication via <code>acr_values=${escapeHtml(STEPUP_ACR)}</code>.</p>
`,
  });
}

function renderHome({ idClaims, accessClaims }) {
  const acr = accessClaims?.acr;
  const isElevated = acr === STEPUP_ACR;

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
  <h2>Step 1 — You are authenticated</h2>
  <p class="muted">Below are the decoded tokens Okta returned. The <code>acr</code> claim on the <strong>access token</strong> is what the resource server uses to decide whether to grant access.</p>
  ${isElevated
    ? `<div class="callout">This access token already has elevated assurance (<code>${escapeHtml(STEPUP_ACR)}</code>). The sensitive page won't re-prompt for MFA until you log out.</div>`
    : `<div class="callout warn">This access token is single-factor. Clicking the button below will redirect to Okta with <code>acr_values=${escapeHtml(STEPUP_ACR)}</code> and your authentication policy will enforce MFA.</div>`
  }
  <a class="btn" href="/sensitive">Show sensitive resource ${isElevated ? '' : '(requires 2FA)'}</a>
</div>

<div class="panel">
  <h2>ID Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(idClaims, null, 2))}</pre>
</div>

<div class="panel">
  <h2>Access Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(accessClaims, null, 2))}</pre>
</div>
`,
  });
}

function renderSensitive({ idClaims, accessClaims }) {
  return layout({
    title: 'Sensitive Resource — Okta Step-Up Auth Demo',
    body: `
<header>
  <h1>Sensitive Resource</h1>
  <div class="row">
    ${acrBadge(accessClaims?.acr)}
    <a class="btn secondary" href="/">Back</a>
    <a class="btn secondary" href="/logout">Logout</a>
  </div>
</header>

<div class="panel">
  <div class="callout">Access granted. The access token's <code>acr</code> is <code>${escapeHtml(accessClaims?.acr || '')}</code>, which matches <code>STEPUP_ACR</code>.</div>
</div>

<div class="panel">
  <h2>Updated Access Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(accessClaims, null, 2))}</pre>
</div>

<div class="panel">
  <h2>Updated ID Token (decoded)</h2>
  <pre>${escapeHtml(JSON.stringify(idClaims, null, 2))}</pre>
</div>
`,
  });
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

app.get('/sensitive', (req, res) => {
  if (!req.session.access_token) return res.redirect('/login');

  const accessClaims = decodeJwt(req.session.access_token);
  if (accessClaims?.acr !== STEPUP_ACR) {
    req.session.pendingReturnTo = '/sensitive';
    const url = buildAuthorizeUrl({ session: req.session, stepUp: true });
    return res.redirect(url);
  }

  const idClaims = decodeJwt(req.session.id_token);
  res.send(renderSensitive({ idClaims, accessClaims }));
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
  console.log(`issuer: ${ISSUER}`);
  console.log(`step-up acr: ${STEPUP_ACR}`);
});
