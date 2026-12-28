import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { Gate } from '../components/Gate.jsx';
import { CodeField, Field, Form, NewPassword, Notice } from '../components/ui.jsx';
import { publicApi } from '../lib/api.js';
import { passkeysSupported, signInWithPasskey } from '../lib/passkeys.js';
import { useSession } from '../lib/session.jsx';

const Email = () => <Field label="Correo" name="email" type="email" autoComplete="username" maxLength={254} required />;

export function LoginPage() {
  const { signIn } = useSession();
  const { state } = useLocation();
  const [challenge, setChallenge] = useState(null);

  if (challenge) {
    return (
      <Gate title="Confirma que eres tú">
        <Form
          key="mfa"
          submit="Verificar"
          secondary={<button type="button" className="quiet" onClick={() => setChallenge(null)}>Volver</button>}
          onSubmit={async ({ code }) => signIn((await publicApi('/login/mfa', { challenge, code: code.trim() })).accessToken)}
        >
          <CodeField name="code" autoFocus hint="Escribe los 6 dígitos de tu aplicación o un código de recuperación." />
        </Form>
      </Gate>
    );
  }
  return (
    <Gate title="Inicia sesión">
      {state?.notice && <Notice tone="success">{state.notice}</Notice>}
      <Form
        key="login"
        submit="Iniciar sesión"
        secondary={<Link to="/olvide">Olvidé mi contraseña</Link>}
        onSubmit={async (body) => {
          const result = await publicApi('/login', body);
          if (result.mfaRequired) setChallenge(result.challenge);
          else await signIn(result.accessToken);
        }}
      >
        <Email />
        <Field label="Contraseña" name="password" type="password" autoComplete="current-password" maxLength={128} required />
      </Form>
      {passkeysSupported && <PasskeyButton />}
      <p>¿No tienes cuenta? <Link to="/registro">Crea una</Link></p>
    </Gate>
  );
}

function PasskeyButton() {
  const { signIn } = useSession();
  return (
    <div className="alternative">
      <p>Si ya agregaste una passkey, entra con tu huella, tu rostro o el PIN del dispositivo.</p>
      <Form submit="Entrar con passkey" tone="plain" onSubmit={async () => signIn(await signInWithPasskey())} />
    </div>
  );
}

function RequestLinkPage({ title, intro, path }) {
  const [sent, setSent] = useState(false);
  return (
    <Gate title={sent ? 'Revisa tu correo' : title}>
      {sent ? (
        <p>Te enviamos los pasos a seguir. Si no llega en unos minutos, mira en la carpeta de correo no deseado.</p>
      ) : (
        <>
          <p>{intro}</p>
          <Form submit="Enviar enlace" onSubmit={async (body) => {
            await publicApi(path, body);
            setSent(true);
          }}>
            <Email />
          </Form>
        </>
      )}
      <p><Link to="/entrar">Volver al inicio de sesión</Link></p>
    </Gate>
  );
}

export const RegisterPage = () => (
  <RequestLinkPage title="Crea tu cuenta" path="/registration" intro="Te enviaremos un enlace para confirmar el correo y elegir tu contraseña." />
);
export const ForgotPage = () => (
  <RequestLinkPage title="Recupera tu acceso" path="/password/forgot" intro="Te enviaremos un enlace para elegir una contraseña nueva." />
);

/** Llega desde un enlace de correo. El token se borra de la barra de direcciones y del historial. */
export function PasswordFromLinkPage({ title, submit, path, notice }) {
  const navigate = useNavigate();
  const { hash } = useLocation();
  const [token] = useState(() => new URLSearchParams(hash.slice(1)).get('token'));
  if (hash) window.history.replaceState(window.history.state, '', window.location.pathname);

  return (
    <Gate title={title}>
      {token ? (
        <Form submit={submit} onSubmit={async ({ password }) => {
          await publicApi(path, { token, password });
          navigate('/entrar', { replace: true, state: { notice } });
        }}>
          <NewPassword name="password" autoFocus />
        </Form>
      ) : (
        <Notice tone="error">El enlace está incompleto. Ábrelo de nuevo desde el correo.</Notice>
      )}
      <p><Link to="/entrar">Ir al inicio de sesión</Link></p>
    </Gate>
  );
}
