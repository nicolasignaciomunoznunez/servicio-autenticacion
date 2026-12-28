import { existsSync } from 'node:fs';
import { chromium } from 'playwright-core';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { PASSWORD, startApp, totp } from '../api/test/helpers.js';

const PORT = 4173;
const ORIGIN = `http://localhost:${PORT}`;
// Con CAPTURAS=docs se guardan las imágenes del README.
const { CAPTURAS: SHOTS, CHROME_PATH } = process.env;

let t, server, browser;
const errors = [];

beforeAll(async () => {
  if (!existsSync('web/dist/index.html')) throw new Error('Primero ejecuta npm run build');
  t = await startApp({ APP_ORIGIN: ORIGIN });
  server = t.app.listen(PORT);
  browser = await chromium.launch({
    ...(CHROME_PATH ? { executablePath: CHROME_PATH } : { channel: 'chrome' }),
    args: process.env.CI || CHROME_PATH ? ['--no-sandbox'] : [],
  });
});
afterAll(async () => {
  await browser?.close();
  server?.close();
  await t?.stop();
});

/** Cada contexto es un navegador distinto, sin nada en común con los demás. */
async function openBrowser(options = {}) {
  const context = await browser.newContext({
    locale: 'es-CL', viewport: { width: 1200, height: 760 }, deviceScaleFactor: SHOTS ? 2 : 1, ...options,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (/Content Security Policy/i.test(message.text())) errors.push(message.text());
  });
  return page;
}
const shot = async (page, name, options) => {
  if (!SHOTS) return;
  await page.evaluate('document.fonts.ready.then(() => true)');
  await page.screenshot({ path: `${SHOTS}/${name}.png`, ...options });
};
const button = (page, name) => page.getByRole('button', { name, exact: true });

async function signIn(page, email) {
  await page.goto(ORIGIN);
  await page.getByLabel('Correo').fill(email);
  await page.getByLabel('Contraseña').fill(PASSWORD);
  await button(page, 'Iniciar sesión').click();
}
const inAccount = (page) => page.getByRole('heading', { name: /^Tu cuenta/ }).waitFor();
const atLogin = (page) => page.getByRole('heading', { name: 'Inicia sesión' }).waitFor();

it('registro, segundo factor y robo de una sesión', async () => {
  const email = 'camila@ejemplo.cl';
  const page = await openBrowser();

  await page.goto(ORIGIN);
  await atLogin(page);
  await shot(page, 'entrar');
  await page.getByRole('link', { name: 'Crea una' }).click();
  await page.getByLabel('Correo').fill(email);
  await button(page, 'Enviar enlace').click();
  await page.getByRole('heading', { name: 'Revisa tu correo' }).waitFor();

  await page.goto(`${ORIGIN}/crear-cuenta#token=${await t.linkToken(email)}`);
  await page.getByLabel('Contraseña nueva').fill(PASSWORD);
  expect(page.url()).not.toContain('token');
  await button(page, 'Crear cuenta').click();
  await page.getByText('Cuenta creada').waitFor();
  await signIn(page, email);
  await inAccount(page);

  // El secreto se lee de la pantalla, igual que lo haría la persona.
  await button(page, 'Activar verificación').click();
  await page.getByLabel('Contraseña actual').fill(PASSWORD);
  await button(page, 'Continuar').click();
  await page.getByRole('img', { name: 'Código QR para tu aplicación' }).waitFor();
  await shot(page, 'activar');
  await page.getByText('No puedo escanearlo').click();
  const secret = await page.locator('details code').innerText();
  await page.getByLabel('Código de verificación').fill(totp(secret));
  await button(page, 'Activar').click();
  await button(page, 'Ya los guardé').waitFor();
  expect(await page.locator('.codes li').count()).toBe(10);
  await button(page, 'Ya los guardé').click();
  await page.getByRole('heading', { name: 'Tu cuenta está protegida con dos pasos' }).waitFor();

  // Entra desde un segundo dispositivo, ahora con código.
  const phone = await openBrowser({
    viewport: { width: 390, height: 800 },
    userAgent: 'Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36',
  });
  await signIn(phone, email);
  await phone.getByLabel('Código de verificación').fill(totp(secret, 1));
  await button(phone, 'Verificar').click();
  await inAccount(phone);
  await page.reload();
  await page.getByText('Chrome en Android').first().waitFor();
  await shot(page, 'cuenta', { fullPage: true });
  await shot(phone, 'celular');

  // Alguien copia las cookies del teléfono a otro equipo y consigue entrar.
  const thief = await openBrowser({
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
  });
  await thief.context().addCookies(await phone.context().cookies());
  await thief.goto(ORIGIN);
  await inAccount(thief);

  // Cuando la persona vuelve a usar su teléfono, la sesión se cierra para ambos.
  await t.root.run("UPDATE refresh_tokens SET used_at = used_at - interval '1 minute'");
  await phone.reload();
  await atLogin(phone);
  await thief.reload();
  await atLogin(thief);

  // La otra sesión sigue abierta y muestra lo que pasó.
  await page.reload();
  await page.getByText('Posible robo: cerramos la sesión').waitFor();
  await shot(page, 'robo', { fullPage: true });
  expect((await t.emailsTo(email)).at(-1).subject).toBe('Cerramos una sesión por seguridad');

  await button(page, 'Salir').click();
  await atLogin(page);
  expect(errors).toEqual([]);
}, 60_000);

it('varias pestañas que vuelven a la vez conservan la sesión', async () => {
  const user = await t.addUser();
  const page = await openBrowser();
  await signIn(page, user.email);
  await inAccount(page);
  const tabs = await Promise.all([1, 2, 3].map(() => page.context().newPage()));
  await Promise.all(tabs.map((tab) => tab.goto(ORIGIN)));
  await Promise.all(tabs.map(inAccount));
  expect(await t.events(user.id)).not.toContain('session.token_reused');
});

it('agrega una passkey, entra con ella y la elimina', async () => {
  const user = await t.addUser();
  const page = await openBrowser();
  // Dispositivo virtual de Chrome, con lector de huella y passkeys guardadas.
  const devtools = await page.context().newCDPSession(page);
  await devtools.send('WebAuthn.enable');
  const { authenticatorId } = await devtools.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
  const passkeyButton = () => button(page, 'Entrar con passkey');

  await signIn(page, user.email);
  await inAccount(page);
  await button(page, 'Agregar passkey').click();
  await page.getByLabel('Contraseña actual').fill(PASSWORD);
  await page.getByLabel('Nombre').fill('Notebook');
  await button(page, 'Continuar').click();
  await page.getByText('Passkey agregada').waitFor();

  await button(page, 'Salir').click();
  await passkeyButton().click();
  await inAccount(page);
  await page.getByText('con passkey').waitFor();
  await page.getByText('usada hace un momento').first().waitFor();

  // Si el lector no reconoce a la persona, no entra y se le explica.
  await button(page, 'Salir').click();
  await devtools.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  await passkeyButton().click();
  await page.getByRole('alert').waitFor();
  await devtools.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
  await passkeyButton().click();
  await inAccount(page);

  await button(page, 'Eliminar la passkey Notebook').click();
  await page.getByLabel('Contraseña actual').fill(PASSWORD);
  await button(page, 'Eliminar').click();
  await page.getByText('Passkey eliminada').waitFor();
  await button(page, 'Salir').click();
  await passkeyButton().click();
  await page.getByText('No se pudo comprobar la passkey').waitFor();
  expect(errors).toEqual([]);
}, 60_000);
