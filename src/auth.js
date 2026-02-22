import crypto from 'node:crypto';
import cookie from 'cookie';

const COOKIE_NAME = 'wv_session';

export function sessionValue(password) {
  return crypto.createHash('sha256').update(`webhook-vault::${password}`).digest('hex');
}

export function authMiddleware(adminPassword) {
  if (!adminPassword) {
    return (req, _res, next) => next();
  }

  return (req, res, next) => {
    if (req.path === '/login') return next();

    const cookies = cookie.parse(req.headers.cookie || '');
    const ok = cookies[COOKIE_NAME] && cookies[COOKIE_NAME] === sessionValue(adminPassword);
    if (ok) return next();

    return res.redirect('/login');
  };
}

export function setSessionCookie(res, adminPassword, { secure }) {
  res.setHeader('Set-Cookie', cookie.serialize(COOKIE_NAME, sessionValue(adminPassword), {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
    maxAge: 60 * 60 * 24 * 30
  }));
}

export function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', cookie.serialize(COOKIE_NAME, '', {
    httpOnly: true,
    sameSite: 'lax',
    secure: false,
    path: '/',
    expires: new Date(0)
  }));
}
