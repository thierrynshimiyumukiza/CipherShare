'use client';

import Link from 'next/link';
import { useSession } from '@/lib/session';

export default function Home() {
  const { state } = useSession();
  return (
    <section className="hero">
      <h1>Share files that only the people you choose can open</h1>
      <p>
        Your browser encrypts each file and message before it is uploaded, separately for every
        person you share with. The server stores only what it cannot read.
      </p>
      {state.me ? (
        <Link className="button primary" href="/dashboard">
          Go to your posts
        </Link>
      ) : (
        <div className="row">
          <Link className="button primary" href="/register">
            Create account
          </Link>
          <Link className="button" href="/login">
            Log in
          </Link>
        </div>
      )}
      <p className="quiet small">
        CipherShare is a course project. Its encryption was written from scratch and has not been
        audited, so do not use it for real sensitive data.
      </p>
    </section>
  );
}
