'use client';

import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { useState } from 'react';
import { ConfirmButton, Notice, Progress, fileSize, useLoad, when } from '@/components/ui';
import { api, crypt, download, messageOf } from '@/lib/client';
import { Protected } from '@/lib/session';
import type { Me, Post } from '@/lib/types';

function saveToDisk(name: string, data: Uint8Array<ArrayBuffer>) {
  // Always a plain download, so a file can never run as a page of this site.
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function View({ me, shareId }: { me: Me; shareId: string }) {
  const router = useRouter();
  const { data, error, reload } = useLoad(async () => {
    const post = await api<Post>('GET', `/posts/${shareId}`);
    return { post, opened: await crypt('openPost', { postId: post.id, copy: post.copy }) };
  }, shareId);
  const [step, setStep] = useState<{ label: string; percent?: number } | null>(null);
  const [result, setResult] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  if (error) {
    return (
      <section className="card narrow">
        <h1>This post cannot be opened</h1>
        <Notice>{error}</Notice>
        <Link href="/dashboard">Back to your posts</Link>
      </section>
    );
  }
  if (!data) return <p className="quiet">Decrypting…</p>;
  const { post, opened } = data;
  const others = post.recipients?.filter((p) => p.userId !== me.id) ?? [];

  async function getFile() {
    setResult(null);
    setStep({ label: 'Downloading' });
    try {
      const sealed = await download(`/posts/${shareId}/download`);
      const file = await crypt(
        'openFile',
        { postId: post.id, copy: post.copy, data: sealed },
        (percent) => setStep({ label: 'Decrypting', percent }),
      );
      saveToDisk(file.name, file.data);
      setResult({ kind: 'ok', text: `${file.name} passed its integrity check and was saved.` });
      reload();
    } catch (e) {
      setResult({ kind: 'error', text: messageOf(e) });
    } finally {
      setStep(null);
    }
  }

  async function act(run: () => Promise<void>) {
    try {
      await run();
    } catch (e) {
      setResult({ kind: 'error', text: messageOf(e) });
    }
  }

  return (
    <article className="card">
      <h1>{opened.title}</h1>
      <p className="quiet">
        From {post.owner}, {when(post.updatedAt)}
        {post.revision > 1 && ' (edited)'}
        {post.expiresAt && `. Expires ${when(post.expiresAt)}`}
      </p>
      {opened.message && <p className="message">{opened.message}</p>}

      {opened.file && (
        <div className="attachment">
          <div className="row spread">
            <span>
              <strong>{opened.file.name}</strong>
              <span className="quiet"> {fileSize(opened.file.size)}</span>
            </span>
            <button className="primary" disabled={step !== null} onClick={() => void getFile()}>
              Download
            </button>
          </div>
          {post.maxDownloads !== null && (
            <small className="quiet">
              {post.downloadCount} of {post.maxDownloads} downloads used
            </small>
          )}
          {step && <Progress {...step} />}
        </div>
      )}
      {result && <Notice kind={result.kind}>{result.text}</Notice>}

      {post.isOwner && (
        <footer>
          <p>
            {others.length > 0
              ? `Shared with ${others.map((p) => p.username).join(', ')}.`
              : 'Only you can open this post.'}
          </p>
          <div className="row">
            <button
              onClick={() =>
                void act(async () => {
                  await navigator.clipboard.writeText(window.location.href);
                  setResult({
                    kind: 'ok',
                    text: 'Link copied. Only the people listed can open it.',
                  });
                })
              }
            >
              Copy link
            </button>
            <Link className="button" href={`/posts/${shareId}/edit`}>
              Edit
            </Link>
            <ConfirmButton
              label="Delete"
              confirm="Delete for everyone"
              onConfirm={() =>
                act(async () => {
                  await api('DELETE', `/posts/${post.id}`);
                  router.push('/dashboard');
                })
              }
            />
          </div>
        </footer>
      )}
    </article>
  );
}

export default function Page() {
  const { shareId } = useParams<{ shareId: string }>();
  return <Protected>{(me) => <View key={shareId} me={me} shareId={shareId} />}</Protected>;
}
