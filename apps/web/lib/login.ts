import type { Setup } from '@/components/second-factor';
import { api, crypt } from './client';

/** The password step. The password itself goes only to the crypto worker. */
export async function passwordStep(username: string, password: string): Promise<Setup | null> {
  const settings = await api<{ salt: string; iterations: number }>('POST', '/auth/params', {
    username,
  });
  const loginValue = await crypt('derive', { password, ...settings });
  const reply = await api<{ setup: Setup | null }>('POST', '/auth/login', { username, loginValue });
  return reply.setup;
}
