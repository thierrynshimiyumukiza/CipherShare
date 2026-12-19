'use client';

import { PASSWORD_MIN_LENGTH } from '@ciphershare/protocol';
import { useState } from 'react';
import { Field, Form, Notice, Progress, useLoad } from '@/components/ui';
import { UserError, api, crypt, download, messageOf } from '@/lib/client';
import { Protected, useSession } from '@/lib/session';
import type { Copy, Me } from '@/lib/types';

function Details({ me }: { me: Me }) {
  const { refresh } = useSession();
  const [form, setForm] = useState({ email: me.email, contact: me.contact, bio: me.bio });
  const [saved, setSaved] = useState(false);
  const input = (name: keyof typeof form) => ({
    value: form[name],
    onChange: (e: { target: { value: string } }) => {
      setSaved(false);
      setForm((old) => ({ ...old, [name]: e.target.value }));
    },
  });
  return (
    <section className="card">
      <h2>Your details</h2>
      <Form
        button="Save"
        busy="Saving…"
        onSubmit={async () => {
          await api('PUT', '/account/me', form);
          await refresh();
          setSaved(true);
        }}
      >
        <Field label="Username" value={me.username} readOnly disabled />
        <Field label="Email" type="email" required {...input('email')} />
        <Field
          label="Contact number"
          type="tel"
          required
          pattern="\+?[0-9 \(\)\-]{6,25}"
          {...input('contact')}
        />
        <Field label="About you" maxLength={300} {...input('bio')} />
        {saved && <Notice kind="ok">Your details were encrypted and saved.</Notice>}
      </Form>
    </section>
  );
}

function Password({ me }: { me: Me }) {
  const { refresh } = useSession();
  const empty = { current: '', next: '', repeat: '', code: '' };
  const [form, setForm] = useState(empty);
  const [done, setDone] = useState(false);
  const input = (name: keyof typeof form) => ({
    required: true,
    value: form[name],
    onChange: (e: { target: { value: string } }) => {
      setDone(false);
      setForm((old) => ({ ...old, [name]: e.target.value }));
    },
  });
  return (
    <section className="card">
      <h2>Change password</h2>
      <p>
        Your keys are encrypted again with the new password. Your other sessions are logged out.
      </p>
      <Form
        button="Change password"
        busy="Encrypting your keys again…"
        onSubmit={async () => {
          if (form.next !== form.repeat) throw new UserError('The two passwords are different.');
          const { salt, iterations } = me;
          const { current, next, code } = form;
          const change = await crypt('startPasswordChange', { current, next, salt, iterations });
          await api('POST', '/account/password', { ...change, code });
          await crypt('finishPasswordChange');
          await refresh();
          setForm(empty);
          setDone(true);
        }}
      >
        <Field
          label="Current password"
          type="password"
          autoComplete="current-password"
          {...input('current')}
        />
        <Field
          label="New password"
          type="password"
          autoComplete="new-password"
          minLength={PASSWORD_MIN_LENGTH}
          {...input('next')}
        />
        <Field
          label="Repeat new password"
          type="password"
          autoComplete="new-password"
          {...input('repeat')}
        />
        <Field
          label="Code from your authenticator app"
          hint="Each code works once. If you have just used one to log in, wait for the next."
          autoComplete="one-time-code"
          {...input('code')}
        />
        {done && <Notice kind="ok">Your password was changed.</Notice>}
      </Form>
    </section>
  );
}

interface Outdated {
  copies: (Copy & { postId: string })[];
  staying: number;
}

function Keys({ me }: { me: Me }) {
  const { refresh } = useSession();
  const active = me.keys.find((k) => k.active)!;
  const version = active.version;
  const prints = useLoad(() => crypt('fingerprints', [active]), String(version));
  const outdated = useLoad(() => api<Outdated>('GET', '/keys/outdated'), String(version));
  const [step, setStep] = useState<{ label: string; percent?: number } | null>(null);
  const [result, setResult] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const waiting = outdated.data?.copies.length ?? 0;

  /** Moves one copy at a time, so it can be stopped and continued later. */
  async function moveCopies(): Promise<string> {
    const { copies, staying } = await api<Outdated>('GET', '/keys/outdated');
    let skipped = 0;
    for (const [i, { postId, ...copy }] of copies.entries()) {
      const label = `Moving post ${i + 1} of ${copies.length}`;
      setStep({ label });
      try {
        const data = copy.fileId ? await download(`/keys/outdated/${postId}/file`) : null;
        const moved = await crypt('moveCopy', { postId, copy, data }, (percent) =>
          setStep({ label, percent }),
        );
        await api('PUT', `/keys/outdated/${postId}`, moved);
      } catch (e) {
        // One damaged or just-edited post must not block the rest.
        if (e instanceof UserError && ['signed_out', 'offline'].includes(e.code)) throw e;
        skipped++;
      }
    }
    await api('POST', '/keys/cleanup');
    const notes = [`Finished. Your key version is now ${active.version}.`];
    if (staying > 0) {
      notes.push(
        `${staying} limited or expired posts stay with the old key, which is kept for them.`,
      );
    }
    if (skipped > 0) notes.push(`${skipped} posts could not be moved and still use the old key.`);
    return notes.join(' ');
  }

  async function run(rotate: boolean) {
    setResult(null);
    try {
      let text: string;
      if (rotate) {
        setStep({ label: 'Creating new keys' });
        const fresh = await crypt('startRotation');
        await api('POST', '/keys/rotate', fresh);
        await crypt('finishRotation');
        text = (await moveCopies()).replace(
          `version is now ${active.version}`,
          `version is now ${fresh.version}`,
        );
      } else {
        text = await moveCopies();
      }
      setResult({ kind: 'ok', text });
    } catch (e) {
      setResult({ kind: 'error', text: messageOf(e) });
    } finally {
      setStep(null);
      await refresh().catch(() => {});
      outdated.reload();
    }
  }

  return (
    <section className="card">
      <h2>Your keys</h2>
      <p>
        Fingerprint of key version {version}: <code className="key">{prints.data?.[0] ?? '…'}</code>
      </p>
      <p className="quiet">
        Someone sending you a file can compare this with what they see, to be sure they have your
        real key.
      </p>
      {step && <Progress {...step} />}
      {result && <Notice kind={result.kind}>{result.text}</Notice>}
      <div className="row">
        {waiting > 0 && (
          <button className="primary" disabled={step !== null} onClick={() => void run(false)}>
            Continue moving {waiting} {waiting === 1 ? 'post' : 'posts'}
          </button>
        )}
        <button disabled={step !== null} onClick={() => void run(true)}>
          Replace my keys
        </button>
      </div>
      <p className="quiet">
        Replacing your keys encrypts your copy of every post again. A 256 KB file takes about ten
        seconds. You can close the page and continue later.
      </p>
    </section>
  );
}

export default function Page() {
  return (
    <Protected>
      {(me) => (
        <>
          <h1>Profile</h1>
          <Details me={me} />
          <Keys me={me} />
          <Password me={me} />
        </>
      )}
    </Protected>
  );
}
