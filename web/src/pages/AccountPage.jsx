import { useCallback, useEffect, useState } from 'react';
import { CodeField, Dialog, Field, Form, NewPassword, Notice } from '../components/ui.jsx';
import { QrCode } from '../components/QrCode.jsx';
import { api, setAccessToken } from '../lib/api.js';
import { ALERTS, describeMethods, EVENTS, formatDate, timeAgo } from '../lib/labels.js';
import { addPasskey, passkeysSupported } from '../lib/passkeys.js';
import { useSession } from '../lib/session.jsx';

const post = (path, body) => api(path, { method: 'POST', body });

export function AccountPage() {
  const { account, reload, signOut } = useSession();
  const [dialog, setDialog] = useState(null);
  const [notice, setNotice] = useState(null);
  // Cambia después de cada acción, para volver a pedir las sesiones y la actividad.
  const [version, setVersion] = useState(0);
  const { email, mfaEnabled, recoveryCodesLeft } = account.user;

  const done = async (message) => {
    setDialog(null);
    setNotice(message);
    setVersion((v) => v + 1);
    await reload();
  };
  const shared = { mfaEnabled, done, close: () => setDialog(null) };

  return (
    <>
      <header className="top">
        <div>
          <span>{email}</span>
          <button className="quiet" onClick={signOut}>Salir</button>
        </div>
      </header>
      <section className={mfaEnabled ? 'hero safe' : 'hero'}>
        <div>
          <h1>{mfaEnabled ? 'Tu cuenta está protegida con dos pasos' : 'Tu cuenta depende solo de la contraseña'}</h1>
          <p>
            {mfaEnabled
              ? `Para entrar se pide un código de tu aplicación. Te quedan ${recoveryCodesLeft} códigos de recuperación.`
              : 'Activa la verificación en dos pasos y nadie podrá entrar aunque conozca tu contraseña.'}
          </p>
          <div className="actions">
            {mfaEnabled ? (
              <>
                <button onClick={() => setDialog('codes')}>Generar códigos nuevos</button>
                <button className="quiet" onClick={() => setDialog('disable')}>Desactivar</button>
              </>
            ) : (
              <button className="primary" onClick={() => setDialog('enable')}>Activar verificación</button>
            )}
          </div>
        </div>
      </section>
      <main className="account">
        {notice && <Notice tone="success">{notice}</Notice>}
        <Sessions key={`s${version}`} done={done} />
        <Passkeys key={`p${version}`} open={setDialog} />
        <section>
          <div className="heading">
            <h2>Contraseña</h2>
            <button onClick={() => setDialog('password')}>Cambiar contraseña</button>
          </div>
          <p>Al cambiarla se cierran tus sesiones en los demás dispositivos.</p>
        </section>
        <Activity key={`a${version}`} />
      </main>
      {dialog === 'enable' && <EnableMfa {...shared} />}
      {dialog === 'codes' && <NewCodes {...shared} />}
      {dialog === 'disable' && <DisableMfa {...shared} />}
      {dialog === 'passkey' && <AddPasskey {...shared} />}
      {dialog?.remove && <RemovePasskey passkey={dialog.remove} {...shared} />}
      {dialog === 'password' && <ChangePassword {...shared} />}
    </>
  );
}

function Sessions({ done }) {
  const [sessions, setSessions] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    api('/me/sessions').then((data) => setSessions(data.sessions), setError);
  }, []);
  const act = (task) => task.catch(setError);

  return (
    <section>
      <div className="heading">
        <h2>Dónde tienes la sesión abierta</h2>
        {sessions?.length > 1 && (
          <button onClick={() => act(post('/me/sessions/close-others').then(() => done('Se cerraron las demás sesiones.')))}>
            Cerrar las demás
          </button>
        )}
      </div>
      {error && <Notice tone="error">{error.message}</Notice>}
      <ul className="rows">
        {sessions?.map((s) => (
          <li key={s.id}>
            <div>
              <strong>{s.device}</strong>
              <small>
                {s.ip} · {describeMethods(s.amr)} · usada {timeAgo(s.lastUsedAt)}
              </small>
            </div>
            {s.current ? (
              <span className="tag">Esta sesión</span>
            ) : (
              <button className="quiet" aria-label={`Cerrar la sesión de ${s.device}`}
                onClick={() => act(api(`/me/sessions/${s.id}`, { method: 'DELETE' }).then(() => done('Sesión cerrada.')))}>
                Cerrar
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Passkeys({ open }) {
  const [passkeys, setPasskeys] = useState([]);
  const [error, setError] = useState(null);
  useEffect(() => {
    api('/me/passkeys').then((data) => setPasskeys(data.passkeys), setError);
  }, []);

  return (
    <section>
      <div className="heading">
        <h2>Passkeys</h2>
        {passkeysSupported && <button onClick={() => open('passkey')}>Agregar passkey</button>}
      </div>
      <p>Entra con tu huella, tu rostro o el PIN del dispositivo. No se pueden adivinar ni entregar por error a un sitio falso.</p>
      {error && <Notice tone="error">{error.message}</Notice>}
      {passkeys.length > 0 && (
        <ul className="rows">
          {passkeys.map((p) => (
            <li key={p.id}>
              <div>
                <strong>{p.name}</strong>
                <small>
                  {p.synced ? 'Sincronizada entre tus dispositivos' : 'Solo en ese dispositivo'} ·{' '}
                  {p.lastUsedAt ? `usada ${timeAgo(p.lastUsedAt)}` : 'sin usar todavía'}
                </small>
              </div>
              <button className="quiet" aria-label={`Eliminar la passkey ${p.name}`} onClick={() => open({ remove: p })}>
                Eliminar
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Activity() {
  const [events, setEvents] = useState([]);
  const [next, setNext] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(async (before) => {
    try {
      const page = await api(`/me/events?limit=10${before ? `&before=${before}` : ''}`);
      setEvents((current) => (before ? [...current, ...page.events] : page.events));
      setNext(page.next);
    } catch (failure) {
      setError(failure);
    }
  }, []);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- el estado cambia al llegar la respuesta
    load();
  }, [load]);

  return (
    <section>
      <h2>Actividad reciente</h2>
      {error && <Notice tone="error">{error.message}</Notice>}
      <ul className="rows">
        {events.map((e) => (
          <li key={e.id} className={ALERTS.has(e.type) ? 'alert' : undefined}>
            <div>
              <strong>{EVENTS[e.type] ?? e.type}</strong>
              <small>{e.device} · {e.ip}</small>
            </div>
            <time dateTime={e.createdAt}>{formatDate(e.createdAt)}</time>
          </li>
        ))}
      </ul>
      {next && <button onClick={() => load(next)}>Ver más</button>}
    </section>
  );
}

const Cancel = ({ close }) => <button type="button" className="quiet" onClick={close}>Cancelar</button>;

/** Los cambios delicados vuelven a pedir las credenciales, aunque la sesión esté abierta. */
const Credentials = ({ mfaEnabled }) => (
  <>
    <Field label="Contraseña actual" name="password" type="password" autoComplete="current-password" maxLength={128} required autoFocus />
    {mfaEnabled && <CodeField name="code" hint="De tu aplicación, o un código de recuperación." />}
  </>
);

function RecoveryCodes({ codes, onSaved }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="stack">
      <p>Guárdalos en un lugar seguro: cada uno te permite entrar una vez si pierdes el teléfono. No se vuelven a mostrar.</p>
      <ul className="codes">{codes.map((code) => <li key={code}>{code}</li>)}</ul>
      <div className="actions">
        <button className="primary" onClick={onSaved}>Ya los guardé</button>
        <button onClick={() => navigator.clipboard.writeText(codes.join('\n')).then(() => setCopied(true))}>
          {copied ? 'Copiados' : 'Copiar'}
        </button>
      </div>
    </div>
  );
}

function EnableMfa({ done, close }) {
  const [enrollment, setEnrollment] = useState(null);
  const [codes, setCodes] = useState(null);
  if (codes) {
    return (
      <Dialog title="Tus códigos de recuperación" dismissable={false}>
        <RecoveryCodes codes={codes} onSaved={() => done('Verificación en dos pasos activada. Las demás sesiones se cerraron.')} />
      </Dialog>
    );
  }
  if (enrollment) {
    return (
      <Dialog title="Escanea el código" onClose={close}>
        <Form key="confirm" submit="Activar" secondary={<Cancel close={close} />} onSubmit={async ({ code }) => {
          const { accessToken, recoveryCodes } = await post('/me/mfa/totp/confirm', { code: code.trim() });
          setAccessToken(accessToken);
          setCodes(recoveryCodes);
        }}>
          <p>Ábrelo con tu aplicación de autenticación y escribe el código que muestra.</p>
          <QrCode value={enrollment.uri} />
          <details>
            <summary>No puedo escanearlo</summary>
            <code>{enrollment.secret}</code>
          </details>
          <CodeField name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoFocus />
        </Form>
      </Dialog>
    );
  }
  return (
    <Dialog title="Activa la verificación en dos pasos" onClose={close}>
      <Form key="password" submit="Continuar" secondary={<Cancel close={close} />}
        onSubmit={async (body) => setEnrollment(await post('/me/mfa/totp', body))}>
        <Credentials />
      </Form>
    </Dialog>
  );
}

function NewCodes({ mfaEnabled, done, close }) {
  const [codes, setCodes] = useState(null);
  return codes ? (
    <Dialog key="codes" title="Tus códigos nuevos" dismissable={false}>
      <RecoveryCodes codes={codes} onSaved={() => done('Códigos nuevos listos. Los anteriores ya no sirven.')} />
    </Dialog>
  ) : (
    <Dialog key="ask" title="Genera códigos nuevos" onClose={close}>
      <Form submit="Generar" secondary={<Cancel close={close} />}
        onSubmit={async (body) => setCodes((await post('/me/mfa/recovery-codes', body)).recoveryCodes)}>
        <p>Los códigos que tienes ahora dejarán de servir.</p>
        <Credentials mfaEnabled={mfaEnabled} />
      </Form>
    </Dialog>
  );
}

function DisableMfa({ mfaEnabled, done, close }) {
  return (
    <Dialog title="Desactiva la verificación en dos pasos" onClose={close}>
      <Form submit="Desactivar" tone="danger" secondary={<Cancel close={close} />} onSubmit={async (body) => {
        await post('/me/mfa/disable', body);
        await done('Verificación en dos pasos desactivada.');
      }}>
        <p>Tu cuenta quedará protegida solo por la contraseña.</p>
        <Credentials mfaEnabled={mfaEnabled} />
      </Form>
    </Dialog>
  );
}

function AddPasskey({ mfaEnabled, done, close }) {
  return (
    <Dialog title="Agrega una passkey" onClose={close}>
      <Form submit="Continuar" secondary={<Cancel close={close} />} onSubmit={async (body) => {
        await addPasskey(body);
        await done('Passkey agregada. Ya puedes entrar con ella.');
      }}>
        <Credentials mfaEnabled={mfaEnabled} />
        <Field label="Nombre" name="name" maxLength={60} required placeholder="Mi teléfono" hint="Para reconocerla después en tu lista." />
      </Form>
    </Dialog>
  );
}

function RemovePasskey({ passkey, mfaEnabled, done, close }) {
  return (
    <Dialog title={`Elimina la passkey ${passkey.name}`} onClose={close}>
      <Form submit="Eliminar" tone="danger" secondary={<Cancel close={close} />} onSubmit={async (body) => {
        await post(`/me/passkeys/${passkey.id}/remove`, body);
        await done('Passkey eliminada. Ya no permite entrar a tu cuenta.');
      }}>
        <p>Dejará de servir para entrar. Después puedes borrarla también de tu dispositivo.</p>
        <Credentials mfaEnabled={mfaEnabled} />
      </Form>
    </Dialog>
  );
}

function ChangePassword({ mfaEnabled, done, close }) {
  return (
    <Dialog title="Cambia tu contraseña" onClose={close}>
      <Form submit="Cambiar contraseña" secondary={<Cancel close={close} />} onSubmit={async (body) => {
        setAccessToken((await post('/me/password', body)).accessToken);
        await done('Contraseña cambiada. Las demás sesiones se cerraron.');
      }}>
        <Credentials mfaEnabled={mfaEnabled} />
        <NewPassword name="newPassword" />
      </Form>
    </Dialog>
  );
}
