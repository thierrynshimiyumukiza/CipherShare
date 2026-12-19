'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { SecondFactor, type Setup } from '@/components/second-factor';
import { Field, Form } from '@/components/ui';
import { passwordStep } from '@/lib/login';
import { useLeaveIfLoggedIn } from '@/lib/session';

/** Where to go afterwards. Only pages of this site are accepted. */
function destination(): string {
  const next = new URLSearchParams(window.location.search).get('next') ?? '';
  const url = new URL(next || '/dashboard', window.location.origin);
  return url.origin === window.location.origin ? url.pathname : '/dashboard';
}

export default function Login() {
  const router = useRouter();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [second, setSecond] = useState<{ setup: Setup | null } | null>(null);
  useLeaveIfLoggedIn(second === null);

  if (second) {
    return (
      <section className="card narrow">
        <SecondFactor setup={second.setup} onDone={() => router.replace(destination())} />
        <button className="link" onClick={() => setSecond(null)}>
          Start again
        </button>
      </section>
    );
  }
  return (
    <section className="card narrow">
      <h1>Log in</h1>
      <Form
        button="Continue"
        busy="Checking your password…"
        onSubmit={async () => {
          const setup = await passwordStep(username.trim().toLowerCase(), password);
          setPassword('');
          setSecond({ setup });
        }}
      >
        <Field
          label="Username"
          autoComplete="username"
          autoCapitalize="none"
          required
          autoFocus
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
        <Field
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Form>
      <p>
        New here? <Link href="/register">Create an account</Link>
      </p>
    </section>
  );
}
