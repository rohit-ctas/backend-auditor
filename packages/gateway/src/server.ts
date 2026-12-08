import { loadDotEnvIfPresent, MongoApiKeyStore, startGatewayFromEnv } from './index.js';

async function main(): Promise<void> {
  loadDotEnvIfPresent();
  const args = process.argv.slice(2);
  const subcommand = args[0] ?? 'serve';

  if (subcommand === 'create-key') {
    const mongoUrl = process.env.MONGODB_URL;
    if (!mongoUrl) {
      console.error('MONGODB_URL environment variable is required for create-key');
      process.exit(1);
    }
    let projectId = 'default-project';
    let projectRoot = process.cwd();
    let label: string | undefined;

    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--project' && args[i + 1]) {
        projectId = args[i + 1] as string;
        i += 1;
      } else if (args[i] === '--root' && args[i + 1]) {
        projectRoot = args[i + 1] as string;
        i += 1;
      } else if (args[i] === '--label' && args[i + 1]) {
        label = args[i + 1];
        i += 1;
      }
    }

    const store = new MongoApiKeyStore({ mongoUrl });
    await store.connect();
    const { plaintextKey, record } = await store.generateKey(projectId, projectRoot, label);
    await store.close();
    console.log('Created API key (shown once, save securely):');
    console.log(`  keyId:      ${record.keyId}`);
    console.log(`  projectId:  ${record.projectId}`);
    console.log(`  projectRoot:${record.projectRoot}`);
    console.log(`  token:      ${plaintextKey}`);
    return;
  }

  const gw = await startGatewayFromEnv();
  console.log(`Backend Auditor Gateway listening on ${gw.url}/mcp (storage: ${gw.storageMode})`);

  const shutdown = async () => {
    await gw.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
