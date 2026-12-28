export const EVENTS = {
  'account.created': 'Se creó la cuenta',
  'login.succeeded': 'Inicio de sesión',
  'login.failed': 'Intento fallido con la contraseña',
  'mfa.failed': 'Intento fallido con el código',
  'mfa.enabled': 'Se activó la verificación en dos pasos',
  'mfa.disabled': 'Se desactivó la verificación en dos pasos',
  'mfa.recovery_code_used': 'Se usó un código de recuperación',
  'mfa.recovery_codes_replaced': 'Se generaron códigos de recuperación nuevos',
  'passkey.added': 'Se agregó una passkey',
  'passkey.removed': 'Se eliminó una passkey',
  'password.changed': 'Se cambió la contraseña',
  'password.reset': 'Se recuperó la contraseña por correo',
  'session.logout': 'Cierre de sesión',
  'session.closed': 'Se cerró una sesión desde otro dispositivo',
  'session.others_closed': 'Se cerraron las demás sesiones',
  'session.token_reused': 'Posible robo: cerramos la sesión',
};
export const ALERTS = new Set(['login.failed', 'mfa.failed', 'session.token_reused', 'mfa.disabled']);

/** Cómo se abrió una sesión, según los métodos que informa el servicio. */
export function describeMethods(amr) {
  if (amr.includes('pop')) return 'con passkey';
  return amr.includes('mfa') ? 'con dos pasos' : 'solo contraseña';
}

const full = new Intl.DateTimeFormat('es-CL', { dateStyle: 'medium', timeStyle: 'short' });
const relative = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });

export const formatDate = (value) => full.format(new Date(value));

export function timeAgo(value) {
  const minutes = Math.round((new Date(value) - Date.now()) / 60_000);
  if (minutes > -1) return 'hace un momento';
  if (minutes > -60) return relative.format(minutes, 'minute');
  if (minutes > -1440) return relative.format(Math.round(minutes / 60), 'hour');
  return relative.format(Math.round(minutes / 1440), 'day');
}
