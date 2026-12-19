'use client';

import { type InputHTMLAttributes, type ReactNode, useEffect, useId, useState } from 'react';
import { messageOf } from '@/lib/client';

export function Notice({
  kind = 'error',
  children,
}: {
  kind?: 'error' | 'ok';
  children: ReactNode;
}) {
  return (
    <p className={`notice ${kind}`} role={kind === 'error' ? 'alert' : 'status'}>
      {children}
    </p>
  );
}

export function Field({
  label,
  hint,
  ...input
}: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-describedby={hint ? `${id}-hint` : undefined} {...input} />
      {hint && (
        <small id={`${id}-hint`} className="quiet">
          {hint}
        </small>
      )}
    </div>
  );
}

/** A form that shows its own progress and errors, and cannot be sent twice. */
export function Form({
  button,
  busy,
  onSubmit,
  children,
}: {
  button: string;
  busy: string;
  onSubmit: () => Promise<void>;
  children: ReactNode;
}) {
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault();
        if (working) return;
        setWorking(true);
        setError('');
        try {
          await onSubmit();
        } catch (e) {
          setError(messageOf(e));
        } finally {
          setWorking(false);
        }
      }}
    >
      {children}
      {error && <Notice>{error}</Notice>}
      <button className="primary" disabled={working}>
        {working ? busy : button}
      </button>
    </form>
  );
}

export function Progress({ label, percent }: { label: string; percent?: number }) {
  const id = useId();
  return (
    <div className="progress" role="status">
      <label htmlFor={id}>
        {label}
        {percent !== undefined && ` ${percent}%`}
      </label>
      <progress id={id} max={100} value={percent} />
    </div>
  );
}

/** Asks once more before doing something that cannot be undone. */
export function ConfirmButton({
  label,
  confirm,
  onConfirm,
}: {
  label: string;
  confirm: string;
  onConfirm: () => Promise<void>;
}) {
  const [asking, setAsking] = useState(false);
  const [working, setWorking] = useState(false);
  if (!asking) {
    return (
      <button type="button" className="danger" onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  }
  return (
    <span className="row">
      <button
        type="button"
        className="danger filled"
        disabled={working}
        onClick={async () => {
          setWorking(true);
          await onConfirm().finally(() => {
            setWorking(false);
            setAsking(false);
          });
        }}
      >
        {working ? 'Working…' : confirm}
      </button>
      <button type="button" disabled={working} onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  );
}

/** Loads data when `key` changes and returns it with any error. */
export function useLoad<T>(load: () => Promise<T>, key: string) {
  const [result, setResult] = useState<{ data?: T; error?: string }>({});
  const [round, setRound] = useState(0);
  useEffect(() => {
    let current = true;
    load().then(
      (data) => current && setResult({ data }),
      (e) => current && setResult({ error: messageOf(e) }),
    );
    return () => {
      current = false;
    };
    // `load` is a new function on every render. `key` says when it really changed.
  }, [key, round]);
  return { ...result, reload: () => setRound((n) => n + 1) };
}

export const when = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export const fileSize = (n: number) => (n < 1024 ? `${n} bytes` : `${(n / 1024).toFixed(1)} KB`);
