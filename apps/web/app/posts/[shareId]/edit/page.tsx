'use client';

import { useParams, useRouter } from 'next/navigation';
import { PostForm } from '@/components/post-form';
import { Notice, useLoad } from '@/components/ui';
import { UserError, api, crypt } from '@/lib/client';
import { Protected } from '@/lib/session';
import type { Me, Post } from '@/lib/types';

function Edit({ me, shareId }: { me: Me; shareId: string }) {
  const router = useRouter();
  const { data, error } = useLoad(async () => {
    const post = await api<Post>('GET', `/posts/${shareId}`);
    if (!post.isOwner) throw new UserError('Only the owner can change this post.');
    return { post, opened: await crypt('openPost', { postId: post.id, copy: post.copy }) };
  }, shareId);

  if (error) return <Notice>{error}</Notice>;
  if (!data) return <p className="quiet">Decrypting…</p>;
  return (
    <section className="card">
      <h1>Edit post</h1>
      <PostForm me={me} existing={data} onSaved={(id) => router.push(`/s/${id}`)} />
    </section>
  );
}

export default function Page() {
  const { shareId } = useParams<{ shareId: string }>();
  return <Protected>{(me) => <Edit me={me} shareId={shareId} />}</Protected>;
}
