import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
import { pinoHttp } from 'pino-http';
import { createAccessTokens } from './lib/access-tokens.js';
import { createCredentials } from './lib/credentials.js';
import { createKeys } from './lib/keys.js';
import { createPasskeys } from './lib/passkeys.js';
import { createSessionCookie } from './lib/session-cookie.js';
import { createReauthenticate, requireAuth } from './middleware/auth.js';
import { errorHandler, notFoundHandler } from './middleware/errors.js';
import { cors, csrfGuard, limiter, pageHeaders, securityHeaders } from './middleware/security.js';
import { accountRouter } from './modules/account.js';
import { loginRouter } from './modules/login.js';
import { meRouter } from './modules/me.js';
import { passkeysRouter } from './modules/passkeys.js';

const WEB_DIST = join(import.meta.dirname, '../../web/dist');

export function createApp({ db, vault, mail, checkBreached, config, logger }) {
  const keys = createKeys({ db, vault });
  const accessTokens = createAccessTokens({ keys, issuer: config.issuer, audience: config.audience });
  const credentials = createCredentials({ db, vault, logger });
  const sessionCookie = createSessionCookie({ config, accessTokens });
  const context = {
    db, vault, mail, checkBreached, config, accessTokens, credentials, sessionCookie,
    passkeys: createPasskeys({ db, config, logger }),
    reauthenticate: createReauthenticate({ db, credentials }),
    throttleReauth: limiter({
      db, name: 'reauth', limit: config.loginRateLimit, minutes: 15, key: (req) => req.auth.user.id,
    }),
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use(
    pinoHttp({
      logger,
      genReqId: () => randomUUID(),
      // Lista cerrada de campos: así un token o contraseña no puede llegar al registro.
      serializers: {
        req: ({ id, method, url }) => ({ id, method, url: url.split('?')[0] }),
        res: ({ statusCode }) => ({ statusCode }),
      },
    }),
  );
  app.use(securityHeaders(config));

  app.get('/health', async (_req, res) => {
    await db.one('SELECT 1');
    res.json({ status: 'ok' });
  });

  // Claves públicas con las que cualquier servicio verifica los tokens de acceso.
  app.get('/.well-known/jwks.json', async (_req, res) => {
    res.set({ 'Cache-Control': 'public, max-age=60', 'Cross-Origin-Resource-Policy': 'cross-origin' });
    res.json(await keys.jwks());
  });

  const v1 = express.Router();
  v1.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  v1.use(cors(config.appOrigin));
  v1.use(limiter({ limit: config.apiRateLimit, minutes: 1 }));
  v1.use(csrfGuard(config.appOrigin));
  v1.use(cookieParser());
  v1.use(express.json({ limit: '32kb' }));
  v1.use(loginRouter(context));
  v1.use(accountRouter(context));
  v1.use('/me', requireAuth(context), meRouter(context));
  v1.use('/me/passkeys', requireAuth(context), passkeysRouter(context));
  v1.use(notFoundHandler);
  app.use('/v1', v1);

  // La interfaz de cuenta es opcional: sin compilar, el servicio funciona igual como API.
  if (existsSync(WEB_DIST)) {
    app.use(pageHeaders);
    app.use(express.static(WEB_DIST, { index: false }));
    // Las rutas de la web las resuelve React.
    app.get('/{*path}', (_req, res) => res.sendFile(join(WEB_DIST, 'index.html')));
  }

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
