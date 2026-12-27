import { isFile } from './home.js';
import { createHttpApp } from './http/app.js';
import { setUp } from './setup.js';

async function main() {
  const { config, db, adminStore, auditStore, accounts, accountAdmin, signIns, mailService, authenticator, cleanupTimer } = await setUp();

  // There is no built-in Web Admin password: it comes from the operator, via env or the local CLI
  const adminStatus = adminStore.ensureBootstrapAdmin(config.adminDefaultUser, config.adminDefaultPassword);
  if (adminStatus === 'created') {
    console.log(
      JSON.stringify({ event: 'bootstrap_admin_created', username: config.adminDefaultUser, mustChangePassword: true })
    );
  } else if (adminStatus === 'setup_required' && config.adminUiEnabled) {
    console.log(
      JSON.stringify({
        event: 'admin_setup_required',
        detail: 'Web console login is locked. Run the local CLI command `password set` to create the admin password.',
      })
    );
  }

  const { BIND_IP, PORT, HOST } = process.env;
  const dropped = adminStore.dropOverriddenNetworkSettings({ bindIp: BIND_IP?.trim(), port: PORT?.trim(), listenHost: HOST?.trim() });
  if (dropped.length > 0) {
    console.warn(JSON.stringify({ event: 'saved_network_settings_dropped', settings: dropped, detail: 'The environment or .env sets other values, which win.' }));
  }
  const networkSettings = adminStore.getNetworkSettings({
    bindIp: config.bindIp,
    port: config.port,
    listenHost: config.host,
  });

  const app = createHttpApp({
    authenticator,
    mailService,
    allowedCorsOrigins: config.allowedCorsOrigins,
    allowedHosts: config.allowedHosts,
    readinessCheck: () => accounts.readiness(),
    admin: {
      enabled: config.adminUiEnabled,
      adminStore,
      auditStore,
      accounts,
      accountAdmin,
      signIns,
      defaultBindIp: config.bindIp,
      defaultPort: config.port,
      defaultListenHost: config.host,
      // As the CLI does, so that both places agree at the next start
      envFilePath: config.envFilePath ?? (process.env.DOCKER_CONTAINER !== 'true' && isFile('./.env') ? './.env' : undefined),
      sessionTtlHours: config.adminSessionTtlHours,
    },
  });

  // Inside Docker, HOST env controls container interface (usually 0.0.0.0);
  // outside Docker, persisted listenHost / port apply on restart.
  const effectiveHost = process.env.DOCKER_CONTAINER === 'true' ? config.host ?? '0.0.0.0' : networkSettings.listenHost;
  const effectivePort = process.env.DOCKER_CONTAINER === 'true' ? config.port : networkSettings.port;

  const server = app.listen(effectivePort, effectiveHost, (err?: Error) => {
    if (err) {
      console.error(JSON.stringify({ event: 'server_start_failed', detail: err.message }));
      process.exit(1);
    }
    console.log(
      JSON.stringify({
        event: 'server_started',
        folder: process.cwd(),
        listenHost: effectiveHost,
        listenPort: effectivePort,
        configuredBindIp: networkSettings.bindIp,
        configuredPort: networkSettings.port,
        adminUiEnabled: config.adminUiEnabled,
        adminUrl: config.adminUiEnabled ? `http://${networkSettings.bindIp}:${networkSettings.port}/admin` : null,
        accounts: accounts.list().filter((a) => a.enabled).map((a) => a.alias),
        apiKeyCount: adminStore.listApiKeys().length,
      })
    );
  });

  const shutdown = (signal: string) => {
    console.log(JSON.stringify({ event: 'server_stopping', signal }));
    clearInterval(cleanupTimer);
    server.close(() => {
      db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  if (process.platform === 'win32') {
    // Ctrl+Break, and closing the console window
    process.on('SIGBREAK', () => shutdown('SIGBREAK'));
    process.on('SIGHUP', () => shutdown('SIGHUP'));
  }
}

try {
  await main();
} catch (err) {
  console.error(JSON.stringify({ event: 'server_start_failed', detail: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
}
