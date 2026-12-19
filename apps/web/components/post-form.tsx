'use client';

import {
  MAX_FILE_NAME_BYTES,
  MAX_MESSAGE_BYTES,
  MAX_TITLE_BYTES,
  newId,
} from '@ciphershare/protocol';
import { useEffect, useId, useState } from 'react';
import { UserError, api, crypt, download, messageOf } from '@/lib/client';
import type { Me, OpenedFile, OpenedPost, Person, Post } from '@/lib/types';
import { Field, Form, Notice, Progress, fileSize } from './ui';

const byteLength = (text: string) => new TextEncoder().encode(text).length;

/** The value a datetime-local input expects, in local time. */
function localTime(iso: string): string {
  const date = new Date(iso);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

/** Creates a post, or edits `existing`. Encrypts everything before it is sent. */
export function PostForm({
  me,
  existing,
  onSaved,
}: {
  me: Me;
  existing?: { post: Post; opened: OpenedPost };
  onSaved: (shareId: string) => void;
}) {
  const before = existing?.post;
  const [title, setTitle] = useState(existing?.opened.title ?? '');
  const [message, setMessage] = useState(existing?.opened.message ?? '');
  const [people, setPeople] = useState<Person[]>(
    before?.recipients?.filter((p) => p.userId !== me.id) ?? [],
  );
  const [prints, setPrints] = useState<Record<string, string>>({});
  const [username, setUsername] = useState('');
  const [personError, setPersonError] = useState('');
  const [adding, setAdding] = useState(false);
  const [keepFile, setKeepFile] = useState(Boolean(existing?.opened.file));
  const [file, setFile] = useState<File | null>(null);
  const [expires, setExpires] = useState(before?.expiresAt ? localTime(before.expiresAt) : '');
  const [limit, setLimit] = useState(before?.maxDownloads?.toString() ?? '');
  const [step, setStep] = useState<{ label: string; percent?: number } | null>(null);
  const messageId = useId();
  const recipientId = useId();

  useEffect(() => {
    void crypt('fingerprints', people).then((found) =>
      setPrints(Object.fromEntries(people.map((p, i) => [p.userId, found[i]]))),
    );
  }, [people]);

  async function addPerson() {
    const name = username.trim().toLowerCase();
    if (!name || adding) return;
    setPersonError('');
    if (name === me.username) return setPersonError('You always keep your own copy.');
    if (people.some((p) => p.username === name)) return setPersonError('Already added.');
    setAdding(true);
    try {
      const person = await api<Person>('POST', '/recipients', { username: name });
      setPeople((list) => [...list, person]);
      setUsername('');
    } catch (error) {
      setPersonError(messageOf(error));
    } finally {
      setAdding(false);
    }
  }

  async function save() {
    if (username.trim()) {
      throw new UserError(`Press Add to include ${username.trim()}, or clear the name.`);
    }
    if (byteLength(title) > MAX_TITLE_BYTES) throw new UserError('The title is too long.');
    if (byteLength(message) > MAX_MESSAGE_BYTES) throw new UserError('The message is too long.');
    if (file && file.size > me.maxFileSize) {
      throw new UserError(`The file is larger than ${fileSize(me.maxFileSize)}.`);
    }
    if (file && byteLength(file.name) > MAX_FILE_NAME_BYTES) {
      throw new UserError('The file name is too long.');
    }

    const mine = me.keys.find((k) => k.active)!;
    const self: Person = before?.recipients?.find((p) => p.userId === me.id) ?? {
      userId: me.id,
      username: me.username,
      keyVersion: mine.version,
      rsaPublic: mine.rsaPublic,
      eccPublic: mine.eccPublic,
    };
    const everyone = [self, ...people];
    const postId = before?.id ?? newId();

    let fileId: string | null = null;
    let plain: Pick<OpenedFile, 'name' | 'type' | 'data'> | null = null;
    let fileFor: string[] = [];
    if (file) {
      fileId = newId();
      plain = {
        name: file.name,
        type: file.type.slice(0, 100),
        data: new Uint8Array(await file.arrayBuffer()),
      };
      fileFor = everyone.map((p) => p.userId);
    } else if (before && keepFile) {
      fileId = before.fileId;
      // New people, and people with new keys, need a copy. That means opening our own first.
      fileFor = everyone.filter((p) => p.copyVersion !== p.keyVersion).map((p) => p.userId);
      if (fileFor.length > 0) {
        setStep({ label: 'Opening the current file' });
        const data = await download(`/posts/${before.shareId}/download`);
        plain = await crypt('openFile', { postId, copy: before.copy, data }, (percent) =>
          setStep({ label: 'Opening the current file', percent }),
        );
      }
    }

    setStep({ label: 'Encrypting' });
    const copies = await crypt(
      'sealPost',
      {
        postId,
        revision: before ? before.revision + 1 : 1,
        title,
        message,
        people: everyone,
        file: plain,
        fileId,
        fileFor,
      },
      (percent) => setStep({ label: 'Encrypting', percent }),
    );
    setStep({ label: 'Uploading' });
    // Keep the exact old time if it was not touched, because the input has no seconds.
    const unchanged = before?.expiresAt && localTime(before.expiresAt) === expires;
    const settings = {
      fileId,
      expiresAt: unchanged ? before.expiresAt : expires ? new Date(expires).toISOString() : null,
      maxDownloads: fileId && limit ? Number(limit) : null,
      copies,
    };
    if (before) {
      await api('PUT', `/posts/${before.id}`, { revision: before.revision, ...settings });
      onSaved(before.shareId);
    } else {
      const { shareId } = await api<{ shareId: string }>('POST', '/posts', {
        id: postId,
        ...settings,
      });
      onSaved(shareId);
    }
  }

  const hasFile = Boolean(file) || keepFile;
  return (
    <Form
      button={before ? 'Save changes' : 'Encrypt and share'}
      busy="Please wait…"
      onSubmit={() => save().finally(() => setStep(null))}
    >
      <Field
        label="Title"
        required
        maxLength={MAX_TITLE_BYTES}
        value={title}
        onChange={(e) => setTitle(e.target.value)}
      />
      <div className="field">
        <label htmlFor={messageId}>Message</label>
        <textarea
          id={messageId}
          rows={5}
          maxLength={MAX_MESSAGE_BYTES}
          value={message}
          onChange={(e) => setMessage(e.target.value)}
        />
      </div>

      <fieldset>
        <legend>Who can open it</legend>
        {people.length > 0 && (
          <ul className="people">
            {people.map((p) => (
              <li key={p.userId}>
                <span>
                  <strong>{p.username}</strong>
                  <small className="quiet">
                    Key fingerprint <code>{prints[p.userId] ?? '…'}</code>
                  </small>
                </span>
                <button
                  type="button"
                  onClick={() => setPeople((list) => list.filter((x) => x.userId !== p.userId))}
                >
                  Remove<span className="sr-only"> {p.username}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
        {people.length < me.maxRecipients ? (
          <div className="field">
            <label htmlFor={recipientId}>Username</label>
            <div className="row">
              <input
                id={recipientId}
                autoCapitalize="none"
                autoComplete="off"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key !== 'Enter') return;
                  e.preventDefault();
                  void addPerson();
                }}
              />
              <button type="button" disabled={adding} onClick={() => void addPerson()}>
                {adding ? 'Adding…' : 'Add'}
              </button>
            </div>
          </div>
        ) : (
          <p className="quiet">A post can have up to {me.maxRecipients} recipients.</p>
        )}
        {personError && <Notice>{personError}</Notice>}
      </fieldset>

      <fieldset>
        <legend>File (optional)</legend>
        {keepFile && existing?.opened.file ? (
          <div className="row spread">
            <span>
              {existing.opened.file.name}{' '}
              <span className="quiet">{fileSize(existing.opened.file.size)}</span>
            </span>
            <button type="button" onClick={() => setKeepFile(false)}>
              Remove or replace
            </button>
          </div>
        ) : (
          <Field
            label="Choose a file"
            type="file"
            hint={`Up to ${fileSize(me.maxFileSize)}. It is encrypted before it leaves this device.`}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        )}
        {hasFile && (
          <Field
            label="Download limit (optional)"
            type="number"
            min={1}
            max={10000}
            value={limit}
            hint="Counted across all recipients. Your own downloads do not count."
            onChange={(e) => setLimit(e.target.value)}
          />
        )}
      </fieldset>

      <Field
        label="Expires (optional)"
        type="datetime-local"
        value={expires}
        hint="After this time, only you can open the post."
        onChange={(e) => setExpires(e.target.value)}
      />
      {step && <Progress {...step} />}
    </Form>
  );
}
