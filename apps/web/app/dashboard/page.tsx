'use client';

import Link from 'next/link';
import { Notice, useLoad, when } from '@/components/ui';
import { api, crypt } from '@/lib/client';
import { Protected } from '@/lib/session';
import type { ListedPost, Me } from '@/lib/types';

type Titled = ListedPost & { opened: string | null };

function PostList({ posts, mine, empty }: { posts: Titled[]; mine: boolean; empty: string }) {
  if (posts.length === 0) return <p className="quiet">{empty}</p>;
  return (
    <ul className="posts">
      {posts.map((p) => (
        <li key={p.id}>
          <Link href={`/s/${p.shareId}`}>
            <strong>
              {p.opened ?? (p.copy ? 'This post failed its integrity check' : 'Expired post')}
            </strong>
            <span className="quiet">
              {!mine && `From ${p.owner}. `}
              {when(p.updatedAt)}
              {p.fileId && ', with a file'}
              {p.maxDownloads !== null && `, ${p.downloadCount} of ${p.maxDownloads} downloads`}
              {p.expiresAt && (p.expired ? ', expired' : `, expires ${when(p.expiresAt)}`)}
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Dashboard({ me }: { me: Me }) {
  const { data, error } = useLoad(async () => {
    const { posts, rejected } = await api<{ posts: ListedPost[]; rejected: number }>(
      'GET',
      '/posts',
    );
    const titles = await crypt('openTitles', posts);
    return { rejected, posts: posts.map((p, i): Titled => ({ ...p, opened: titles[i] })) };
  }, 'posts');

  return (
    <>
      <div className="row spread">
        <h1>Your posts</h1>
        <Link className="button primary" href="/posts/new">
          New post
        </Link>
      </div>
      {error && <Notice>{error}</Notice>}
      {!data && !error && <p className="quiet">Decrypting your posts…</p>}
      {data && (
        <>
          {data.rejected > 0 && (
            <Notice>
              {data.rejected} {data.rejected === 1 ? 'post' : 'posts'} failed the integrity check
              and cannot be shown.
            </Notice>
          )}
          <PostList
            mine
            posts={data.posts.filter((p) => p.ownerId === me.id)}
            empty="You have not shared anything yet. Create a post to send a message or file."
          />
          <h2>Shared with you</h2>
          <PostList
            mine={false}
            posts={data.posts.filter((p) => p.ownerId !== me.id)}
            empty={`Nobody has shared anything with you yet. They will need your username, ${me.username}.`}
          />
        </>
      )}
    </>
  );
}

export default function Page() {
  return <Protected>{(me) => <Dashboard me={me} />}</Protected>;
}
