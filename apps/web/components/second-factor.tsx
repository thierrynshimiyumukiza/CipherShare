'use client';

import QRCode from 'qrcode';
import { useEffect, useState } from 'react';
import { api } from '@/lib/client';
import { useSession } from '@/lib/session';
import { Field, Form } from './ui';

export interface Setup {
  secret: string;
  uri: string;
}

/** The second login step. Also sets up the authenticator app the first time. */
export function SecondFactor({ setup, onDone }: { setup: Setup | null; onDone: () => void }) {
  const { refresh } = useSession();
  const [code, setCode] = useState('');
  const [qr, setQr] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  useEffect(() => {
    if (setup) void QRCode.toDataURL(setup.uri, { margin: 1, width: 200 }).then(setQr);
  }, [setup]);

  if (recoveryCodes) {
    return (
      <>
        <h1>Save your recovery codes</h1>
        <p>
          If you lose your phone, each of these codes lets you log in once. This is the only time
          they are shown.
        </p>
        <ul className="codes">
          {recoveryCodes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <button className="primary" onClick={onDone}>
          I have saved them
        </button>
      </>
    );
  }

  return (
    <>
      <h1>{setup ? 'Set up two-step login' : 'Enter your code'}</h1>
      {setup ? (
        <>
          <p>Scan this with an authenticator app, such as Google Authenticator or Aegis.</p>
          {qr && <img className="qr" src={qr} alt="QR code for your authenticator app" />}
          <p className="quiet">
            Cannot scan it? Type this key: <code className="key">{setup.secret}</code>
          </p>
        </>
      ) : (
        <p>Open your authenticator app and enter the current code, or use a recovery code.</p>
      )}
      <Form
        button="Verify"
        busy="Checking…"
        onSubmit={async () => {
          const result = await api<{ recoveryCodes: string[] | null }>('POST', '/auth/verify', {
            code,
          });
          // Show the codes before anything else can fail or navigate away.
          if (result.recoveryCodes) setRecoveryCodes(result.recoveryCodes);
          await refresh(true);
          if (!result.recoveryCodes) onDone();
        }}
      >
        <Field
          label={setup ? 'Six-digit code' : 'Code'}
          autoComplete="one-time-code"
          inputMode={setup ? 'numeric' : 'text'}
          maxLength={19}
          required
          autoFocus
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
      </Form>
    </>
  );
}
