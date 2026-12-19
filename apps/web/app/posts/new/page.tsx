'use client';

import { useRouter } from 'next/navigation';
import { PostForm } from '@/components/post-form';
import { Protected } from '@/lib/session';

export default function Page() {
  const router = useRouter();
  return (
    <Protected>
      {(me) => (
        <section className="card">
          <h1>New post</h1>
          <PostForm me={me} onSaved={(shareId) => router.push(`/s/${shareId}`)} />
        </section>
      )}
    </Protected>
  );
}
