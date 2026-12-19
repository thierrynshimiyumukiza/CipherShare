'use client';

import { PASSWORD_MIN_LENGTH } from '@ciphershare/protocol';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { SecondFactor, type Setup } from '@/components/second-factor';
import { Field, Form } from '@/components/ui';
import { UserError, api, crypt } from '@/lib/client';
import { passwordStep } from '@/lib/login';
import { useLeaveIfLoggedIn } from '@/lib/session';

export default function Register() {
  const router = useRouter();
  const [form, setForm] = useState({
    username: '',
    email: '',
    contact: '',
    password: '',
    repeat: '',
  });
  const [setup, setSetup] = useState<Setup | null>(null);
  useLeaveIfLoggedIn(setup === null);

  const input = (name: keyof typeof form) => ({
    required: true,
    value: form[name],
    onChange: (e: { target: { value: string } }) =>
      setForm((old) => ({ ...old, [name]: e.target.value })),
  });

  if (setup) {
    return (
      <section className="card narrow">
        <SecondFactor setup={setup} onDone={() => router.replace('/dashboard')} />
      </section>
    );
  }
  return (
    <section className="card narrow">
      <h1>Create your account</h1>
      <Form
        button="Create account"
        busy="Creating your keys…"
        onSubmit={async () => {
          const { password, repeat, email, contact } = form;
          const username = form.username.trim().toLowerCase();
          if (password !== repeat) throw new UserError('The two passwords are different.');
          const secrets = await crypt('register', { username, password });
          await api('POST', '/auth/register', { username, email, contact, bio: '', ...secrets });
          const next = await passwordStep(username, password);
          setForm((old) => ({ ...old, password: '', repeat: '' }));
          setSetup(next);
        }}
      >
        <Field
          label="Username"
          hint="3 to 30 letters, numbers or underscores. It cannot be changed later."
          autoComplete="username"
          autoCapitalize="none"
          pattern="[A-Za-z0-9_]{3,30}"
          autoFocus
          {...input('username')}
        />
        <Field label="Email" type="email" autoComplete="email" {...input('email')} />
        <Field
          label="Contact number"
          type="tel"
          autoComplete="tel"
          pattern="\+?[0-9 \(\)\-]{6,25}"
          {...input('contact')}
        />
        <Field
          label="Password"
          type="password"
          autoComplete="new-password"
          minLength={PASSWORD_MIN_LENGTH}
          hint={`At least ${PASSWORD_MIN_LENGTH} characters`}
          {...input('password')}
        />
        <Field
          label="Repeat password"
          type="password"
          autoComplete="new-password"
          {...input('repeat')}
        />
        <label className="check">
          <input type="checkbox" required />
          <span>
            I understand that if I forget my password, nobody can recover my files, including the
            administrator.
          </span>
        </label>
      </Form>
      <p>
        Already registered? <Link href="/login">Log in</Link>
      </p>
    </section>
  );
}
