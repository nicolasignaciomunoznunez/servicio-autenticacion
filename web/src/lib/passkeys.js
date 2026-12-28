import { browserSupportsWebAuthn, startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { api, publicApi } from './api.js';

export const passkeysSupported = browserSupportsWebAuthn();

const MESSAGES = {
  NotAllowedError: 'Se canceló o se acabó el tiempo. Vuelve a intentarlo.',
  InvalidStateError: 'Este dispositivo ya tiene una passkey para tu cuenta.',
};
/** El navegador describe sus errores en inglés y para programadores. */
async function ceremony(task) {
  try {
    return await task();
  } catch (error) {
    throw Object.assign(new Error(MESSAGES[error.name] ?? 'Tu dispositivo no pudo completar la operación.', { cause: error }), {
      details: [],
    });
  }
}

export async function signInWithPasskey() {
  const optionsJSON = await publicApi('/login/passkey/options');
  const response = await ceremony(() => startAuthentication({ optionsJSON }));
  return (await publicApi('/login/passkey', { response })).accessToken;
}

export async function addPasskey({ name, ...credentials }) {
  const optionsJSON = await api('/me/passkeys/options', { method: 'POST', body: credentials });
  const response = await ceremony(() => startRegistration({ optionsJSON }));
  await api('/me/passkeys', { method: 'POST', body: { name, response } });
}
