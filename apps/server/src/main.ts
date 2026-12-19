import { existsSync } from 'node:fs';
import { createApp } from './app.js';
import { loadConfig, masterPassphrase } from './config.js';
import { connectPostgres } from './db.js';
import { seedAdmin } from './seed-admin.js';
import { Services } from './services.js';

async function main() {
  if (existsSync('.env')) process.loadEnvFile('.env');
  const config = loadConfig(process.env);
  const passphrase = await masterPassphrase(process.env);
  const db = connectPostgres(config.databaseUrl);
  const services = await Services.start(config, db, passphrase);
  if (await seedAdmin(services, process.env.ADMIN_EMAIL, process.env.ADMIN_PASSWORD)) {
    console.log('Created the first administrator, username "admin"');
  }
  // Keep secrets away from anything that later reads the environment.
  delete process.env.MASTER_PASSPHRASE;
  delete process.env.ADMIN_PASSWORD;
  createApp(services).listen(config.port, (error) => {
    if (error) throw error;
    console.log(`CipherShare server listening on port ${config.port}`);
  });
}

main().catch((error: Error) => {
  console.error('Could not start:', error.message || error.name);
  process.exit(1);
});
