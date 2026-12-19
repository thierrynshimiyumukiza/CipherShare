'use client';

import { type ReactNode, useState } from 'react';
import { ConfirmButton, Notice, useLoad, when } from '@/components/ui';
import { api, messageOf } from '@/lib/client';
import { Protected } from '@/lib/session';
import type { Me } from '@/lib/types';

interface Page {
  more: boolean;
  rejected: number;
}

/** Loads one page of a list and shows it with paging and integrity warnings. */
function Paged<T extends Page>({
  path,
  children,
}: {
  path: string;
  children: (data: T, act: (run: () => Promise<unknown>) => Promise<void>) => ReactNode;
}) {
  const [page, setPage] = useState(0);
  const [failure, setFailure] = useState('');
  const url = `${path}?page=${page}`;
  const { data, error, reload } = useLoad(() => api<T>('GET', url), url);
  if (error) return <Notice>{error}</Notice>;
  if (!data) return <p className="quiet">Loading…</p>;
  const act = async (run: () => Promise<unknown>) => {
    setFailure('');
    try {
      await run();
    } catch (e) {
      setFailure(messageOf(e));
    }
    reload();
  };
  return (
    <>
      {data.rejected > 0 && (
        <Notice>{data.rejected} records on this page failed their integrity check.</Notice>
      )}
      {failure && <Notice>{failure}</Notice>}
      <div className="scroll">{children(data, act)}</div>
      {(page > 0 || data.more) && (
        <div className="row">
          <button disabled={page === 0} onClick={() => setPage(page - 1)}>
            Previous
          </button>
          <button disabled={!data.more} onClick={() => setPage(page + 1)}>
            Next
          </button>
        </div>
      )}
    </>
  );
}

interface Users extends Page {
  users: {
    id: string;
    username: string;
    role: string;
    status: 'active' | 'disabled';
    twoFactor: boolean;
    createdAt: string;
  }[];
}

function Accounts({ me }: { me: Me }) {
  return (
    <Paged<Users> path="/admin/users">
      {({ users }, act) => (
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>Two-step</th>
              <th>Joined</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const next = u.status === 'active' ? 'disabled' : 'active';
              return (
                <tr key={u.id}>
                  <td>{u.username}</td>
                  <td>{u.role}</td>
                  <td>{u.twoFactor ? 'On' : 'Not set up'}</td>
                  <td>{when(u.createdAt)}</td>
                  <td>{u.status}</td>
                  <td>
                    {u.id !== me.id && (
                      <button
                        onClick={() =>
                          void act(() =>
                            api('PUT', `/admin/users/${u.id}/status`, { status: next }),
                          )
                        }
                      >
                        {u.status === 'active' ? 'Disable' : 'Restore'}
                        <span className="sr-only"> {u.username}</span>
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

interface Shares extends Page {
  shares: {
    id: string;
    owner: string;
    hasFile: boolean;
    expired: boolean;
    expiresAt: string | null;
    maxDownloads: number | null;
    downloadCount: number;
    createdAt: string;
  }[];
}

function ShareList() {
  return (
    <>
      <p className="quiet">You can remove a share, but you cannot see what is in it.</p>
      <Paged<Shares> path="/admin/shares">
        {({ shares }, act) =>
          shares.length === 0 ? (
            <p className="quiet">Nothing has been shared yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Owner</th>
                  <th>Created</th>
                  <th>File</th>
                  <th>Downloads</th>
                  <th>Expiry</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {shares.map((p) => (
                  <tr key={p.id}>
                    <td>{p.owner}</td>
                    <td>{when(p.createdAt)}</td>
                    <td>{p.hasFile ? 'Yes' : 'No'}</td>
                    <td>
                      {p.downloadCount}
                      {p.maxDownloads !== null && ` of ${p.maxDownloads}`}
                    </td>
                    <td>{p.expired ? 'Expired' : p.expiresAt ? when(p.expiresAt) : 'None'}</td>
                    <td>
                      <ConfirmButton
                        label="Remove"
                        confirm="Remove share"
                        onConfirm={() => act(() => api('DELETE', `/admin/shares/${p.id}`))}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </Paged>
    </>
  );
}

interface Logs extends Page {
  logs: {
    id: string;
    at: string;
    action: string;
    username: string | null;
    detail: Record<string, unknown> | null;
  }[];
}

function Audit() {
  return (
    <Paged<Logs> path="/admin/logs">
      {({ logs }) => (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Event</th>
              <th>User</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id}>
                <td>{when(l.at)}</td>
                <td>{l.action}</td>
                <td>{l.username ?? '–'}</td>
                <td className="quiet">
                  {Object.entries(l.detail ?? {})
                    .map(([k, v]) => `${k}: ${String(v)}`)
                    .join(', ')}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

interface SystemKeyList {
  current: number;
  keys: { purpose: string; version: number; createdAt: string }[];
}

function SystemKeys() {
  const { data, error, reload } = useLoad(
    () => api<SystemKeyList>('GET', '/admin/system-keys'),
    '',
  );
  const [result, setResult] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  return (
    <>
      <p>
        These keys encrypt profiles and logs, and tag every record. They are stored encrypted under
        a master key that exists only in the server&apos;s memory.
      </p>
      {error && <Notice>{error}</Notice>}
      {data && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Purpose</th>
                <th>Version</th>
                <th>Created</th>
                <th>Use</th>
              </tr>
            </thead>
            <tbody>
              {data.keys.map((k) => (
                <tr key={k.purpose + k.version}>
                  <td>{k.purpose}</td>
                  <td>{k.version}</td>
                  <td>{when(k.createdAt)}</td>
                  <td>
                    {k.purpose === 'lookup' || k.version === data.current ? 'Current' : 'Retired'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {result && <Notice kind={result.kind}>{result.text}</Notice>}
      <ConfirmButton
        label="Rotate system keys"
        confirm="Re-encrypt all records now"
        onConfirm={async () => {
          setResult(null);
          try {
            const r = await api<{ version: number; updated: number; rejected: number }>(
              'POST',
              '/admin/system-keys/rotate',
            );
            const text = `Version ${r.version} is in use. ${r.updated} records were updated.`;
            setResult(
              r.rejected > 0
                ? { kind: 'error', text: `${text} ${r.rejected} failed their integrity check.` }
                : { kind: 'ok', text },
            );
          } catch (e) {
            setResult({ kind: 'error', text: messageOf(e) });
          }
          reload();
        }}
      />
    </>
  );
}

const TABS = ['Accounts', 'Shares', 'Logs', 'System keys'] as const;

function Admin({ me }: { me: Me }) {
  const [tab, setTab] = useState<(typeof TABS)[number]>('Accounts');
  if (me.role !== 'admin') return <Notice>Only an administrator can open this page.</Notice>;
  return (
    <>
      <h1>Administration</h1>
      <div className="tabs" role="group" aria-label="Section">
        {TABS.map((t) => (
          <button key={t} aria-pressed={tab === t} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </div>
      <section className="card">
        {tab === 'Accounts' && <Accounts me={me} />}
        {tab === 'Shares' && <ShareList />}
        {tab === 'Logs' && <Audit />}
        {tab === 'System keys' && <SystemKeys />}
      </section>
    </>
  );
}

export default function Page() {
  return <Protected>{(me) => <Admin me={me} />}</Protected>;
}
