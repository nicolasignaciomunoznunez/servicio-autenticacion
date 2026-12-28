import { readFileSync } from 'node:fs';
import { z } from 'zod';

const bool = z.enum(['true', 'false']).transform((v) => v === 'true');
const origin = z.url({ protocol: /^https?$/ }).transform((v) => new URL(v).origin);

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().min(0).max(65535).default(4000),
    // Nombre que ve la persona en su aplicación de códigos.
    APP_NAME: z.string().min(1).max(50).default('Servicio de autenticación'),
    // Aplicación web que usa el servicio: única autorizada por CORS y destino de los enlaces de correo.
    APP_ORIGIN: origin.default('http://localhost:5173'),
    // Identidad del servicio (iss) y de las API que aceptan sus tokens (aud).
    TOKEN_ISSUER: z.url().default('http://localhost:4000'),
    TOKEN_AUDIENCE: z.string().min(1).default('mis-servicios'),
    DB_HOST: z.string().default('127.0.0.1'),
    DB_PORT: z.coerce.number().int().default(5432),
    DB_NAME: z.string().regex(/^\w+$/).default('autenticacion'),
    DB_USER: z.string().regex(/^\w+$/).default('auth_app'),
    DB_PASSWORD: z.string().min(1),
    // TLS hacia PostgreSQL. Desactivarlo solo es razonable en la misma máquina o red privada.
    DB_TLS: bool.optional(),
    DB_TLS_CA_FILE: z.string().optional(),
    ENCRYPTION_KEY: z
      .string()
      .regex(/^[0-9a-f]{64}$/i, 'debe tener 32 bytes en hexadecimal (openssl rand -hex 32)')
      .transform((v) => Buffer.from(v, 'hex')),
    SMTP_URL: z.url({ protocol: /^smtps?$/ }).optional(),
    MAIL_FROM: z.string().default('Servicio de autenticación <no-responder@localhost>'),
    COOKIE_SECURE: bool.optional(),
    // Consulta anónima a Have I Been Pwned al elegir contraseña.
    BREACH_CHECK: bool.optional(),
    // Cantidad de proxies de confianza delante del servicio; con 0 se ignora X-Forwarded-For.
    TRUST_PROXY: z.coerce.number().int().min(0).default(0),
    LOGIN_RATE_LIMIT: z.coerce.number().int().positive().default(20),
    EMAIL_RATE_LIMIT: z.coerce.number().int().positive().default(5),
    API_RATE_LIMIT: z.coerce.number().int().positive().default(300),
    LOG_LEVEL: z.enum(['silent', 'error', 'warn', 'info', 'debug']).default('info'),
  })
  .superRefine((env, ctx) => {
    if (env.NODE_ENV === 'production' && !env.SMTP_URL) {
      ctx.addIssue({ code: 'custom', path: ['SMTP_URL'], message: 'es obligatoria en producción' });
    }
  })
  .transform((env) => {
    const production = env.NODE_ENV === 'production';
    return {
      env: env.NODE_ENV,
      port: env.PORT,
      appName: env.APP_NAME,
      appOrigin: env.APP_ORIGIN,
      issuer: env.TOKEN_ISSUER,
      audience: env.TOKEN_AUDIENCE,
      db: {
        host: env.DB_HOST,
        port: env.DB_PORT,
        database: env.DB_NAME,
        user: env.DB_USER,
        password: env.DB_PASSWORD,
        ssl: (env.DB_TLS ?? production) && {
          rejectUnauthorized: true,
          ...(env.DB_TLS_CA_FILE && { ca: readFileSync(env.DB_TLS_CA_FILE, 'utf8') }),
        },
      },
      encryptionKey: env.ENCRYPTION_KEY,
      smtpUrl: env.SMTP_URL,
      mailFrom: env.MAIL_FROM,
      cookieSecure: env.COOKIE_SECURE ?? production,
      breachCheck: env.BREACH_CHECK ?? production,
      trustProxy: env.TRUST_PROXY,
      loginRateLimit: env.LOGIN_RATE_LIMIT,
      emailRateLimit: env.EMAIL_RATE_LIMIT,
      apiRateLimit: env.API_RATE_LIMIT,
      logLevel: env.LOG_LEVEL,
    };
  });

/** Valida el entorno al arrancar: es preferible no iniciar que iniciar mal configurado. */
export function loadConfig(env = process.env) {
  const result = schema.safeParse(env);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Configuración no válida:\n${problems.join('\n')}`);
  }
  return result.data;
}
