import { ACCESS_SECONDS } from './access-tokens.js';
import { oneTimeTokenPattern } from './one-time-tokens.js';
import { SESSION_DAYS } from './sessions.js';

/** Entrega y lectura de los tokens. El de refresco va solo en la cookie, fuera del alcance de JavaScript. */
export function createSessionCookie({ config, accessTokens }) {
  // El prefijo __Host- impide que un subdominio fije la cookie, pero exige HTTPS.
  const name = config.cookieSecure ? '__Host-refresh' : 'refresh';
  const options = { httpOnly: true, secure: config.cookieSecure, sameSite: 'strict', path: '/' };

  return {
    read(req) {
      const token = req.cookies[name];
      return typeof token === 'string' && oneTimeTokenPattern.test(token) ? token : null;
    },
    clear: (res) => res.clearCookie(name, options),
    async respond(res, session, extra) {
      const accessToken = await accessTokens.issue(session);
      res.cookie(name, session.refreshToken, { ...options, maxAge: SESSION_DAYS * 86_400_000 });
      res.json({ accessToken, tokenType: 'Bearer', expiresIn: ACCESS_SECONDS, ...extra });
    },
  };
}
