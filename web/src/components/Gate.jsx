const LINKS = [0, 1, 2, 3];

/** Pantalla dividida para entrar: a la izquierda, la cadena de tokens y el eslabón repetido. */
export function Gate({ title, children }) {
  return (
    <div className="gate">
      <aside>
        <svg viewBox="0 0 400 300" aria-hidden="true">
          {LINKS.map((i) => (
            <rect key={i} className={i === 3 ? 'link current' : 'link'} x={28 + i * 78} y="72" width="110" height="62" rx="31" />
          ))}
          <path className="copy" d="M129 140v52" />
          <rect className="link stolen" x="74" y="200" width="110" height="62" rx="31" />
          <path className="cut" d="M196 214l34 34M230 214l-34 34" />
        </svg>
        <p>Cada credencial de sesión sirve una sola vez. Si alguien usa una copia, la sesión se cierra.</p>
      </aside>
      <main>
        <h1>{title}</h1>
        {children}
      </main>
    </div>
  );
}
