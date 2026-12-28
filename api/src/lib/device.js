const first = (options, ua) => options.find(([pattern]) => pattern.test(ua))?.[1];

// El orden importa: Edge y Opera también dicen ser Chrome, y Chrome dice ser Safari.
const BROWSERS = [
  [/Edg/, 'Edge'],
  [/OPR\//, 'Opera'],
  [/Firefox\/|FxiOS/, 'Firefox'],
  [/Chrome\/|CriOS/, 'Chrome'],
  [/Safari\//, 'Safari'],
];
const SYSTEMS = [
  [/iPhone|iPad/, 'iOS'],
  [/Android/, 'Android'],
  [/Windows/, 'Windows'],
  [/Mac OS X/, 'macOS'],
  [/Linux/, 'Linux'],
];

/** Descripción legible y estable: no cambia con cada versión del navegador. */
export function describeDevice(userAgent = '') {
  const browser = first(BROWSERS, userAgent);
  const system = first(SYSTEMS, userAgent);
  if (!browser && !system) return 'Dispositivo desconocido';
  return [browser ?? 'Navegador desconocido', system].filter(Boolean).join(' en ');
}

export const clientOf = (req) => ({ device: describeDevice(req.get('user-agent')), ip: req.ip });
