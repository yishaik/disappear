// Desktop OAuth only. All network destinations are constants, including the token endpoint.
import { createServer } from 'node:http';
import { randomBytes, createHash } from 'node:crypto';
import { once } from 'node:events';
import { readPrivate } from '../shared/privateFiles.js';
import { openBrowser } from '../shared/csv.js';
import { requestedScopes } from './accessProviders.js';

const loopback = '127.0.0.1';

export function readDesktopClient(file) {
  let client;
  try { client = JSON.parse(readPrivate(file)).installed; } catch { /* Report a generic error below. */ }
  if (!client || typeof client.client_id !== 'string' || !/^[a-z0-9_-]+\.apps\.googleusercontent\.com$/i.test(client.client_id) ||
    typeof client.client_secret !== 'string' || !client.client_secret) {
    throw new Error('Supply a Google Desktop OAuth client JSON file with --client. Keep it outside the checkout.');
  }
  return { client_id: client.client_id, client_secret: client.client_secret };
}

function launch(url) {
  console.error('Sign in to Google in your browser. If it does not open, visit this link on this computer.\n' + url);
  openBrowser(url);
}

export async function desktopLogin(policy, client, { show = launch, request = fetch, timeoutMs = 180000 } = {}) {
  const state = randomBytes(32).toString('base64url');
  const verifier = randomBytes(48).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const server = createServer({ maxHeaderSize: 16384, requestTimeout: 5000 });
  server.maxConnections = 8;
  server.listen(0, loopback);
  await once(server, 'listening');
  const origin = 'http://' + loopback + ':' + server.address().port;
  const redirect = origin + '/';
  const params = new URLSearchParams({
    client_id: client.client_id, redirect_uri: redirect, response_type: 'code', scope: requestedScopes(policy).join(' '),
    state, code_challenge: challenge, code_challenge_method: 'S256', prompt: 'select_account consent',
    access_type: 'online', include_granted_scopes: 'false',
  });

  let code;
  let timer;
  try {
    code = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Sign-in timed out')), timeoutMs);
      server.on('request', (req, res) => {
        const reply = (status, message) => {
          res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
            'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'none'", Connection: 'close' });
          res.end(message);
        };
        let url;
        try { url = new URL(req.url, origin); } catch { return reply(400, 'Invalid request'); }
        if (req.method !== 'GET' || req.headers.host !== new URL(origin).host || url.origin !== origin || url.pathname !== '/' ||
          url.searchParams.getAll('state').length !== 1 || url.searchParams.get('state') !== state) {
          return reply(400, 'Invalid login response');
        }
        const codes = url.searchParams.getAll('code');
        if (url.searchParams.has('error') || codes.length !== 1 || !codes[0]) {
          reply(400, 'Authorization was not completed. Return to the terminal.');
          return reject(new Error('Google authorization declined'));
        }
        reply(200, 'Response received. Close this window and check the terminal.');
        resolve(codes[0]);
      });
      Promise.resolve(show('https://accounts.google.com/o/oauth2/v2/auth?' + params)).catch(reject);
    });
  } finally {
    clearTimeout(timer);
    server.close();
    server.closeAllConnections();
  }

  const response = await request('https://oauth2.googleapis.com/token', {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
    body: new URLSearchParams({ client_id: client.client_id, client_secret: client.client_secret,
      code, code_verifier: verifier, redirect_uri: redirect, grant_type: 'authorization_code' }),
  });
  if (!response.ok) throw new Error('Token exchange failed');
  const { access_token, scope, token_type, expires_in } = await response.json();
  return { access_token, scope, token_type, expires_in };
}
