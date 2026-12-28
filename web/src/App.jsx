import { Navigate, Route, Routes } from 'react-router';
import { Notice } from './components/ui.jsx';
import { useSession } from './lib/session.jsx';
import { ForgotPage, LoginPage, PasswordFromLinkPage, RegisterPage } from './pages/access.jsx';
import { AccountPage } from './pages/AccountPage.jsx';

export function App() {
  const { account, problem } = useSession();
  if (problem) return <Notice tone="error">{problem.message}. Recarga la página.</Notice>;
  if (account === undefined) return null;
  return (
    <Routes>
      {/* Los enlaces de correo funcionan también con una sesión abierta. */}
      <Route path="/crear-cuenta" element={
        <PasswordFromLinkPage title="Elige tu contraseña" submit="Crear cuenta" path="/registration/complete"
          notice="Cuenta creada. Ya puedes iniciar sesión." />
      } />
      <Route path="/nueva-clave" element={
        <PasswordFromLinkPage title="Elige una contraseña nueva" submit="Guardar contraseña" path="/password/reset"
          notice="Contraseña cambiada. Inicia sesión con la nueva." />
      } />
      {account ? (
        <>
          <Route path="/" element={<AccountPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </>
      ) : (
        <>
          <Route path="/entrar" element={<LoginPage />} />
          <Route path="/registro" element={<RegisterPage />} />
          <Route path="/olvide" element={<ForgotPage />} />
          <Route path="*" element={<Navigate to="/entrar" replace />} />
        </>
      )}
    </Routes>
  );
}
