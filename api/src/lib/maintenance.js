/** Borra lo que ya no sirve. Se puede ejecutar en varias instancias a la vez sin problema. */
export async function cleanUp(db) {
  await db.run('DELETE FROM one_time_tokens WHERE expires_at < now()');
  await db.run("DELETE FROM auth_attempts WHERE updated_at < now() - interval '1 day'");
  await db.run('DELETE FROM rate_limits WHERE reset_at < now()');
  await db.run("DELETE FROM outbox WHERE created_at < now() - interval '1 day'");
  // Al borrar la sesión se van sus tokens usados. Se conserva un tiempo para reconocer dispositivos.
  await db.run("DELETE FROM sessions WHERE COALESCE(revoked_at, expires_at) < now() - interval '90 days'");
}

/** Repite una tarea sin superponerla consigo misma. Devuelve una función para detenerla. */
export function every(milliseconds, task, onError) {
  let timer;
  let stopped = false;
  let running;
  const loop = async () => {
    running = task().catch(onError);
    await running;
    if (!stopped) timer = setTimeout(loop, milliseconds);
  };
  loop();
  return async () => {
    stopped = true;
    clearTimeout(timer);
    await running;
  };
}
