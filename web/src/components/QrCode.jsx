import { create } from 'qrcode';

const MARGIN = 3;

/** Se dibuja en el navegador: el secreto no pasa por ningún servicio externo. */
export function QrCode({ value }) {
  const { size, data } = create(value, { errorCorrectionLevel: 'M' }).modules;
  let path = '';
  data.forEach((dark, i) => {
    if (dark) path += `M${(i % size) + MARGIN} ${Math.floor(i / size) + MARGIN}h1v1h-1z`;
  });
  const side = size + MARGIN * 2;
  return (
    <svg className="qr" viewBox={`0 0 ${side} ${side}`} role="img" aria-label="Código QR para tu aplicación" shapeRendering="crispEdges">
      <rect width={side} height={side} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
