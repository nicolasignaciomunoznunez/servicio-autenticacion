import { createContext, use, useCallback, useEffect, useMemo, useState } from 'react';
import { api, publicApi, refresh, setAccessToken, whenSignedOut } from './api.js';

const SessionContext = createContext(null);
export const useSession = () => use(SessionContext);

/** `account` es undefined mientras se averigua, null sin sesión, o los datos de la cuenta. */
export function SessionProvider({ children }) {
  const [account, setAccount] = useState();
  const [problem, setProblem] = useState(null);

  const reload = useCallback(async () => setAccount(await api('/me')), []);

  useEffect(() => {
    let current = true;
    whenSignedOut(() => setAccount(null));
    refresh()
      .then(() => api('/me'))
      .then((data) => current && setAccount(data))
      .catch((error) => {
        if (!current) return;
        if (error.status === 401) setAccount(null);
        else setProblem(error);
      });
    return () => (current = false);
  }, []);

  const value = useMemo(
    () => ({
      account,
      problem,
      reload,
      async signIn(token) {
        setAccessToken(token);
        await reload();
      },
      async signOut() {
        await publicApi('/logout');
        setAccessToken(null);
        setAccount(null);
      },
    }),
    [account, problem, reload],
  );
  return <SessionContext value={value}>{children}</SessionContext>;
}
