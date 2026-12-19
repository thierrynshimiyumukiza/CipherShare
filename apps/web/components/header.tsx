'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useSession } from '@/lib/session';

export function Header() {
  const { state, logout } = useSession();
  const path = usePathname();
  const link = (href: string, label: string) => (
    <Link href={href} aria-current={path === href ? 'page' : undefined}>
      {label}
    </Link>
  );
  return (
    <header className="top">
      <Link href="/" className="brand">
        CipherShare
      </Link>
      <nav aria-label="Main">
        {state.me ? (
          <>
            {link('/dashboard', 'Posts')}
            {link('/profile', 'Profile')}
            {state.me.role === 'admin' && link('/admin', 'Admin')}
            <button className="link" onClick={() => void logout()}>
              Log out
            </button>
          </>
        ) : (
          state.status === 'out' && (
            <>
              {link('/login', 'Log in')}
              {link('/register', 'Create account')}
            </>
          )
        )}
      </nav>
    </header>
  );
}
