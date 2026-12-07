import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';

const route = '/voc-talk.html';
const cookieName = '__Secure-voc_talk_access';
const sessionLength = 8 * 60 * 60 * 1000;
const attemptWindow = 5 * 60 * 1000;
const maxFailedAttempts = 30;

const {
  RENDER_EXTERNAL_URL,
  VOC_TALK_ORIGIN = RENDER_EXTERNAL_URL,
  HOST = RENDER_EXTERNAL_URL ? '0.0.0.0' : '127.0.0.1',
  PORT = '3000',
} = process.env;
const accessCode = process.env.VOC_TALK_ACCESS_CODE?.trim();
const origin = new URL(VOC_TALK_ORIGIN);
if (origin.protocol !== 'https:' || VOC_TALK_ORIGIN !== origin.origin) {
  throw new Error('VOC_TALK_ORIGIN must be an HTTPS origin without a trailing slash.');
}
if (!accessCode || accessCode.length < 12 || accessCode.length > 128) {
  throw new Error('Set VOC_TALK_ACCESS_CODE to a code of 12 to 128 characters.');
}

const site = readFileSync(new URL('./voc-talk.html', import.meta.url));
const digest = (value) => createHash('sha256').update(value).digest();
const accessCodeHash = digest(accessCode);
const sessions = new Map();
let failures = 0;
let resetAttemptsAt = 0;

function accessPage(message = '') {
  const error = message ? '<p class="error" role="alert">' + message + '</p>' : '';
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
  <link rel="icon" href="data:,">
  <title>그룹원 접속 | 상생 VOC Talk</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      color: #182b25;
      background: #f4f7f5;
      font: 16px/1.55 "Pretendard", "Noto Sans KR", "Noto Sans CJK KR", "Malgun Gothic", "Apple SD Gothic Neo", system-ui, sans-serif;
    }
    main {
      width: min(460px, calc(100% - 32px));
      margin: clamp(24px, 10vh, 100px) auto;
      background: #fff;
      border: 1px solid #dde8e1;
      border-radius: 22px;
      overflow: hidden;
    }
    header { padding: 28px 28px 30px; color: #fff; background: linear-gradient(110deg, #0c3227, #14644d); }
    h1, h2, p { margin: 0; }
    h1 { margin: 6px 0 8px; font-size: 36px; line-height: 1.2; letter-spacing: -.06em; }
    header p { color: #d5f4e5; font-size: 14px; }
    section { padding: 25px 28px 28px; }
    h2 { font-size: 21px; letter-spacing: -.04em; }
    section p { margin-top: 5px; color: #4c645b; font-size: 14px; }
    label { display: block; margin: 18px 0 6px; font-size: 14px; font-weight: 700; }
    input, button { width: 100%; min-height: 46px; border-radius: 9px; font: inherit; }
    input { border: 1px solid #cddcd3; padding: 9px 11px; color: #182b25; }
    button { margin-top: 11px; border: 0; background: #14644d; color: #fff; font-weight: 700; cursor: pointer; }
    button:hover { background: #0b503d; }
    :focus-visible { outline: 3px solid #248267; outline-offset: 3px; }
    .error { margin-top: 10px; padding: 8px 10px; border-radius: 8px; background: #fff2ed; color: #8a341f; }
  </style>
</head>
<body>
  <main>
    <header>
      <p>상생EHS그룹 · 시연판</p>
      <h1>상생 VOC Talk</h1>
      <p>그룹장이 직접, 빠르게 답합니다</p>
    </header>
    <section aria-labelledby="access-heading">
      <h2 id="access-heading">그룹원 접속</h2>
      <p>공유받은 접속 코드를 입력해 주세요.</p>
      <form method="post" action="${route}">
        <label for="access-code">접속 코드</label>
        <input type="password" id="access-code" name="accessCode" maxlength="128" autocomplete="off" required>
        ${error}
        <button type="submit">들어가기</button>
      </form>
    </section>
  </main>
</body>
</html>`;
}

function send(response, status, body, headers = {}) {
  response.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'private, no-store',
    'Content-Security-Policy': "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    ...headers,
  });
  response.end(body);
}

function authorized(request) {
  const cookies = (request.headers.cookie ?? '').split(/;\s*/);
  const cookie = cookies.find((entry) => entry.startsWith(cookieName + '='));
  return cookie !== undefined && sessions.get(cookie.slice(cookieName.length + 1)) > Date.now();
}

async function readAccessCode(request) {
  let body = '';
  request.setEncoding('utf8');
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    if (Buffer.byteLength(body + chunk) > 1024) {
      request.resume();
      return null;
    }
    body += chunk;
  }
  const values = new URLSearchParams(body).getAll('accessCode');
  return values.length === 1 ? values[0] : null;
}

async function handle(request, response) {
  const path = request.url.split('?')[0];
  if (path === '/' && (request.method === 'GET' || request.method === 'HEAD')) {
    return send(response, 302, '', { Location: route });
  }
  if (path !== route) return send(response, 404, '페이지가 없습니다.');
  if (request.method === 'GET' || request.method === 'HEAD') {
    return send(response, 200, authorized(request) ? site : accessPage());
  }
  if (request.method !== 'POST') return send(response, 405, '', { Allow: 'GET, HEAD, POST' });
  if (request.headers.origin !== origin.origin) return send(response, 403, '같은 사이트에서 다시 접속해 주세요.');
  if (request.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') {
    return send(response, 415, '접속 화면에서 다시 시도해 주세요.');
  }

  const code = await readAccessCode(request);
  if (code === null) return send(response, 400, accessPage('접속 코드를 다시 입력해 주세요.'));
  const now = Date.now();
  if (now >= resetAttemptsAt) {
    resetAttemptsAt = now + attemptWindow;
    failures = 0;
  }
  if (failures >= maxFailedAttempts) {
    return send(response, 429, accessPage('시도가 많습니다. 잠시 후 다시 시도해 주세요.'), {
      'Retry-After': String(Math.ceil((resetAttemptsAt - now) / 1000)),
    });
  }
  if (!timingSafeEqual(digest(code.trim()), accessCodeHash)) {
    failures += 1;
    return send(response, 401, accessPage('접속 코드가 맞지 않습니다. 다시 확인해 주세요.'));
  }

  for (const [token, expiresAt] of sessions) {
    if (expiresAt <= now) sessions.delete(token);
  }
  const token = randomBytes(32).toString('base64url');
  sessions.set(token, now + sessionLength);
  return send(response, 303, '', {
    Location: route,
    'Set-Cookie': cookieName + '=' + token + '; Path=' + route + '; Secure; HttpOnly; SameSite=Lax',
  });
}

const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, (request, response) => {
  handle(request, response).catch(() => {
    if (!response.headersSent && !response.destroyed) send(response, 500, '접속 중 오류가 발생했습니다.');
    else if (!response.writableEnded) response.end();
  });
});
server.listen(Number(PORT), HOST, () => console.log('VOC Talk running on port ' + PORT));
