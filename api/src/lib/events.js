/** Historial de seguridad. La cuenta de la aplicación solo puede leerlo y agregar, no cambiarlo. */
export const recordEvent = (tx, userId, type, { device, ip }) =>
  tx.run('INSERT INTO security_events (user_id, type, device, ip) VALUES ($1, $2, $3, $4)', [
    userId, type, device, ip,
  ]);
