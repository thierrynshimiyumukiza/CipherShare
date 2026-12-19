'use client';

import { usePathname, useRouter } from 'next/navigation';
import {
  type ReactNode,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { PasswordForm } from '@/components/password-form';
import { api, crypt, forgetKeys, setCsrf, setSignedOutHandler } from './client';
import type { Me } from './types';

type State =
  | { status: 'loading' | 'out'; me: null }
  /** Logged in, but the page was reloaded, so the keys are no longer in memory. */
  | { status: 'locked' | 'in'; me: Me };

interface Session {
  state: State;
  /** Reads the account again. Pass true right after the password was entered, to open the keys. */
  refresh: (unlock?: boolean) => Promise<void>;
  logout: () => Promise<void>;
}

const Context = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(Context);
  if (!session) throw new Error('useSession needs a SessionProvider');
  return session;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: 'loading', me: null });

  const signOut = useCallback(() => {
    forgetKeys();
    setCsrf('');
    setState({ status: 'out', me: null });
  }, []);

  const refresh = useCallback(async (unlock = false) => {
    const me = await api<Me>('GET', '/account/me');
    setCsrf(me.csrf);
    if (unlock) await crypt('unlock', { id: me.id, username: me.username, keys: me.keys });
    setState((old) => ({ status: unlock || old.status === 'in' ? 'in' : 'locked', me }));
  }, []);

  useEffect(() => {
    setSignedOutHandler(signOut);
    refresh().catch(signOut);
  }, [refresh, signOut]);

  const logout = useCallback(async () => {
    try {
      await api('POST', '/account/logout');
    } finally {
      // A full page load clears everything from memory, and no page can redirect in between.
      forgetKeys();
      window.location.assign('/');
    }
  }, []);

  const value = useMemo(() => ({ state, refresh, logout }), [state, refresh, logout]);
  return <Context value={value}>{children}</Context>;
}

/** For the login and registration pages: leaves if someone is already logged in. */
export function useLeaveIfLoggedIn(waiting: boolean) {
  const { state } = useSession();
  const router = useRouter();
  const leave = waiting && state.me !== null;
  useEffect(() => {
    if (leave) router.replace('/dashboard');
  }, [leave, router]);
}

/** Shows its children only with an open session. Otherwise asks for a login or the password. */
export function Protected({ children }: { children: (me: Me) => ReactNode }) {
  const { state, refresh, logout } = useSession();
  const router = useRouter();
  const path = usePathname();

  useEffect(() => {
    if (state.status === 'out') router.replace(`/login?next=${encodeURIComponent(path)}`);
  }, [state.status, router, path]);

  if (state.status === 'in') return children(state.me);
  if (state.status !== 'locked') return <p className="quiet">Loading…</p>;

  const { me } = state;
  return (
    <section className="card narrow">
      <h1>Unlock your keys</h1>
      <p>
        You are logged in as <strong>{me.username}</strong>. Your private keys are forgotten when
        the page reloads, so enter your password to open them again.
      </p>
      <PasswordForm
        button="Unlock"
        onSubmit={async (password) => {
          await crypt('derive', { password, salt: me.salt, iterations: me.iterations });
          await refresh(true);
        }}
      />
      <button className="link" onClick={() => void logout()}>
        Log out instead
      </button>
    </section>
  );
}
