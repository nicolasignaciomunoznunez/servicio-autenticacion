import { useEffect, useId, useRef, useState } from 'react';

export function Field({ label, hint, error, ...input }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-describedby={hint || error ? `${id}-nota` : undefined} aria-invalid={Boolean(error)} {...input} />
      {(error || hint) && <small id={`${id}-nota`} className={error ? 'error' : undefined}>{error ?? hint}</small>}
    </div>
  );
}

export const NewPassword = (props) => (
  <Field label="Contraseña nueva" type="password" autoComplete="new-password" minLength={12} maxLength={128} required
    hint="Mínimo 12 caracteres. Una frase larga funciona mejor que símbolos difíciles de recordar." {...props} />
);

export const CodeField = (props) => (
  <Field label="Código de verificación" autoComplete="one-time-code" autoCapitalize="characters" spellCheck={false}
    maxLength={11} required className="code" {...props} />
);

export const Notice = ({ tone = 'info', children }) => (
  <p className={`notice ${tone}`} role={tone === 'error' ? 'alert' : 'status'}>{children}</p>
);

const TONES = { primary: 'primary', danger: 'danger', plain: undefined };

/** Formulario que envía sus campos por nombre y muestra el error de cada uno. */
export function Form({ onSubmit, submit, children, secondary, tone = 'primary' }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function handle(event) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(Object.fromEntries(new FormData(form)));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const detail = error?.details?.map((d) => d.message).join('. ');
  return (
    <form onSubmit={handle}>
      {error && <Notice tone="error">{detail || error.message}</Notice>}
      {children}
      <div className="actions">
        <button className={TONES[tone]} disabled={busy}>{submit}</button>
        {secondary}
      </div>
    </form>
  );
}

export function Dialog({ title, onClose, children, dismissable = true }) {
  const ref = useRef(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} onCancel={(event) => {
      event.preventDefault();
      if (dismissable) onClose();
    }}>
      <h2 id={id}>{title}</h2>
      {children}
    </dialog>
  );
}
