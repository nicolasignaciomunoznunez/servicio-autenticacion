# Servicio de autenticación

[![CI](https://github.com/nicolasignaciomunoznunez/servicio-autenticacion/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasignaciomunoznunez/servicio-autenticacion/actions/workflows/ci.yml)

Servicio que se encarga del registro, el inicio de sesión y las sesiones para que otras aplicaciones no tengan que hacerlo. Passkeys, verificación en dos pasos, rotación de tokens y detección de sesiones robadas. Node.js con Express y PostgreSQL, y una interfaz de cuenta en React.

![Cuenta protegida con dos pasos y sesiones abiertas](docs/cuenta.png)

## Qué hace

- **Detecta sesiones robadas.** Cada token de refresco sirve una vez. Si aparece uno ya usado, hay dos copias: se cierra la sesión y se avisa por correo.
- **Ingreso con passkeys.** Huella, rostro o PIN en vez de contraseña, sin escribir el correo. Una página falsa no obtiene nada que sirva.
- **Verificación en dos pasos.** Códigos TOTP para cualquier aplicación de autenticación y diez códigos de recuperación. Ningún código sirve dos veces.
- **Tokens que otros servicios verifican solos.** Acceso con JWT ES256 de 5 minutos y claves públicas en `/.well-known/jwks.json`, que se rotan sin cortar el servicio.
- **Control para la persona.** Ve sus sesiones por dispositivo, las cierra al instante y revisa su historial de seguridad.
- **Correos confiables.** Se guardan cifrados junto con la operación que los origina y se reintentan si el servidor de correo falla.

## Cómo se detecta el robo

```mermaid
sequenceDiagram
    participant P as Persona
    participant S as Servicio
    participant L as Ladrón
    P->>S: Inicia sesión
    S-->>P: Token A
    Note over L: Copia el token A
    L->>S: Renueva con A
    S-->>L: Token B (A queda usado)
    P->>S: Renueva con A
    S-->>P: 401, sesión cerrada y correo de aviso
    L->>S: Renueva con B
    S-->>L: 401
```

Da igual quién renueve primero: en cuanto la otra parte usa su copia, la sesión se cierra para ambas. Dos pestañas que renuevan a la vez no son un robo, así que durante 10 segundos el token repetido recibe un `409` sin ningún token nuevo, y el cliente reintenta con la cookie ya actualizada.

| Inicio de sesión | Activación con código QR |
| --- | --- |
| ![Inicio de sesión](docs/entrar.png) | ![Código QR](docs/activar.png) |

## Probarlo

Con Docker:

```bash
cp .env.example .env
# Completa DB_PASSWORD, DB_ADMIN_PASSWORD y ENCRYPTION_KEY (openssl rand -hex 32 sirve para las tres)
docker compose up -d --build
```

La aplicación queda en <http://localhost:4000>. Crea una cuenta con cualquier correo: los mensajes no salen de tu equipo y se leen en <http://localhost:8025>.

Para desarrollar, con Node.js 22 y PostgreSQL 16 o posterior en tu equipo:

```bash
npm ci
npm run db:migrate   # crea la base, las tablas, la cuenta del servicio y la primera clave de firma
npm run dev          # el servicio, con los correos en la consola
npm run dev:web      # en otra terminal: http://localhost:5173
```

## Usarlo desde otro servicio

La interfaz es opcional: sin compilar `web/`, queda solo la API.

El otro servicio no necesita secretos ni acceso a la base, solo las claves públicas:

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';

const keys = createRemoteJWKSet(new URL('http://localhost:4000/.well-known/jwks.json'), {
  // Por defecto son 10 minutos: es lo que una clave revocada seguiría sirviendo aquí.
  cacheMaxAge: 60_000,
});

export async function requireUser(req, res, next) {
  try {
    const token = req.get('authorization')?.replace(/^Bearer /i, '') ?? '';
    const { payload } = await jwtVerify(token, keys, {
      issuer: 'http://localhost:4000',
      audience: 'mis-servicios',
      algorithms: ['ES256'],
      typ: 'at+jwt',
    });
    req.user = { id: payload.sub, mfa: payload.amr.includes('mfa') };
    next();
  } catch {
    res.status(401).end();
  }
}
```

## API

| Ruta | Para qué |
| --- | --- |
| `POST /v1/registration` | Pide el enlace de registro |
| `POST /v1/registration/complete` | Crea la cuenta con el enlace y una contraseña |
| `POST /v1/login` | Entrega el token de acceso, o un desafío si hay segundo factor |
| `POST /v1/login/mfa` | Completa el desafío |
| `POST /v1/login/passkey/options` y `/v1/login/passkey` | Entra con una passkey |
| `POST /v1/token/refresh` | Renueva el token de acceso con la cookie |
| `POST /v1/logout` | Cierra la sesión |
| `POST /v1/password/forgot` y `/reset` | Recupera la contraseña |
| `GET /v1/me` | Datos de la cuenta |
| `GET /v1/me/events` | Historial de seguridad |
| `GET /v1/me/sessions` | Sesiones abiertas |
| `DELETE /v1/me/sessions/:id` | Cierra una |
| `POST /v1/me/sessions/close-others` | Cierra las demás |
| `POST /v1/me/password` | Cambia la contraseña |
| `GET /v1/me/passkeys` | Passkeys registradas |
| `POST /v1/me/passkeys/options` y `/v1/me/passkeys` | Agrega una |
| `POST /v1/me/passkeys/:id/remove` | La elimina |
| `POST /v1/me/mfa/totp` y `/confirm` | Activa la verificación en dos pasos |
| `POST /v1/me/mfa/disable` | La desactiva |
| `POST /v1/me/mfa/recovery-codes` | Genera códigos de recuperación nuevos |

## Decisiones de seguridad

| Riesgo | Qué se hace | Dónde |
| --- | --- | --- |
| Robo del token de refresco | Rotación con detección de reutilización. Un índice único impide que una sesión tenga dos tokens vigentes. | [`sessions.js`](api/src/lib/sessions.js) |
| XSS que busca tokens | El de refresco va solo en una cookie `HttpOnly`, `Secure` y `SameSite=Strict`. | [`session-cookie.js`](api/src/lib/session-cookie.js) |
| Phishing | Las passkeys firman el sitio donde está la persona, y se comprueban origen, desafío de un solo uso y verificación con huella, rostro o PIN. | [`passkeys.js`](api/src/lib/passkeys.js) |
| Fuerza bruta del segundo factor | Cinco intentos por desafío, contados antes de comprobar. Además, cada intento suma en la cuenta antes de comprobarse: ni pedir desafíos nuevos ni enviarlos a la vez da más intentos. | [`credentials.js`](api/src/lib/credentials.js) |
| Adivinar contraseñas | Cinco fallos bloquean a la dirección que falla, no al dueño. Quien reparte los intentos entre varias direcciones se detiene a los veinte. Las esperas se duplican. | [`attempts.js`](api/src/lib/attempts.js) |
| Ingreso en curso durante un cambio de contraseña | Al abrir la sesión se bloquea la cuenta y se confirma que la contraseña comprobada sigue vigente. | [`credentials.js`](api/src/lib/credentials.js) |
| Copia de la sesión actual | Cambiar la contraseña o activar el segundo factor cierra todas las sesiones y entrega tokens nuevos a quien hizo el cambio. | [`sessions.js`](api/src/lib/sessions.js) |
| Código TOTP interceptado | Se recuerda el último intervalo aceptado y no se repite, ni en solicitudes simultáneas. | [`credentials.js`](api/src/lib/credentials.js) |
| Token de acceso robado | Cambiar la contraseña, el segundo factor o las passkeys pide de nuevo las credenciales. | [`me.js`](api/src/modules/me.js) |
| Cuenta creada con un correo ajeno | La contraseña se elige desde el enlace del correo, nunca antes. | [`account.js`](api/src/modules/account.js) |
| Enumeración de cuentas | Misma respuesta exista o no la cuenta, en registro, inicio y recuperación. Al fallar un ingreso, el historial se escribe sin demorar la respuesta, para que el tiempo no la delate. | [`credentials.js`](api/src/lib/credentials.js) |
| Falsificación de JWT | El algoritmo lo fija el servidor. Se prueban token sin firma, alterado y confusión HS256. | [`access-tokens.js`](api/src/lib/access-tokens.js) |
| Contraseñas débiles o filtradas | Argon2id, mínimo 12 caracteres y consulta a Have I Been Pwned enviando solo 5 caracteres del hash. | [`passwords.js`](api/src/lib/passwords.js) |
| Filtración de la base | Tokens guardados como hash. Secretos TOTP, claves de firma y correos cifrados con AES-256-GCM y atados a su fila. | [`vault.js`](api/src/lib/vault.js) |
| Compromiso del servicio | Su cuenta de PostgreSQL no puede cambiar tablas, editar el historial ni tocar las claves de firma. | [`migrate.js`](api/src/migrate.js) |

### Límites conocidos

- Al cerrar una sesión, este servicio la rechaza de inmediato, pero los demás aceptan su token de acceso hasta que vence (5 minutos como máximo).
- Si se pierde la respuesta de una renovación por un corte de red, el cliente queda con un token usado y habrá que iniciar sesión otra vez.
- Quien conozca un correo y use al menos dos direcciones puede bloquear esa cuenta fallando a propósito, por hasta 15 minutos cada vez. Entrar con una passkey no se ve afectado. Quien comparta la dirección del dueño, como en una misma oficina, puede bloquearlo con cinco fallos. Con cuatro direcciones o más también puede agotar los correos de recuperación de esa hora.
- Pedir otro enlace de recuperación anula el anterior, también si lo pide un tercero. Siempre sirve el último que llegó.
- Entrar con passkey no pide además el código TOTP: ya combina el dispositivo con la huella, el rostro o el PIN.
- Cambiar la contraseña no elimina las passkeys. Si sospechas de una, hay que quitarla de la lista.
- Las passkeys quedan atadas al dominio de `APP_ORIGIN`: si cambia, hay que registrarlas de nuevo.
- Cambiar `ENCRYPTION_KEY` deja ilegibles los secretos ya guardados: no hay recifrado automático.

## Operación

```bash
npm run keys:rotate                # publica una clave nueva y empieza a usarla en 10 minutos
npm run keys:rotate -- --revocar   # si una clave se filtró: elimina las anteriores
```

Revocar no es instantáneo. Cada instancia de este servicio recuerda las claves 30 segundos, y los demás servicios, lo que diga su `cacheMaxAge` (un minuto en el ejemplo de arriba). **Si la clave se filtró, después de revocar reinicia este servicio y los que verifican sus tokens.** Hasta entonces aceptarán tokens falsificados con ella.

## Pruebas

```bash
npm test                            # API
npm run build && npm run test:e2e   # recorrido en Chrome, con el robo de una sesión incluido
npm run lint
```

Las de la API usan PostgreSQL real y la misma cuenta de permisos mínimos que el servicio. Cada archivo crea su propia base y la borra al terminar. La conexión administradora se indica con `TEST_DB_HOST`, `TEST_DB_PORT`, `TEST_DB_ADMIN_USER` y `TEST_DB_ADMIN_PASSWORD`.

## Estructura

```
api/   Servicio en Express: módulos, middleware, migraciones y pruebas
web/   Interfaz de cuenta en React con Vite
e2e/   Recorrido completo en el navegador
```
