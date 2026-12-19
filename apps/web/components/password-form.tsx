'use client';

import { useState } from 'react';
import { UserError } from '@/lib/client';
import { Field, Form } from './ui';

/** Asks for the password of an account that is already logged in. */
export function PasswordForm({
  button,
  onSubmit,
}: {
  button: string;
  onSubmit: (password: string) => Promise<void>;
}) {
  const [password, setPassword] = useState('');
  return (
    <Form
      button={button}
      busy="Opening your keys…"
      onSubmit={async () => {
        try {
          await onSubmit(password);
        } catch (error) {
          // A wrong password cannot pass the check on the stored keys.
          if (error instanceof UserError && error.code === 'crypto') {
            throw new UserError('The password is wrong.');
          }
          throw error;
        }
      }}
    >
      <Field
        label="Password"
        type="password"
        autoComplete="current-password"
        required
        autoFocus
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
    </Form>
  );
}
