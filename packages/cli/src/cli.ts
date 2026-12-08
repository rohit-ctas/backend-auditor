import {
  CLI_VERSION,
  parseCliArgs,
  runDoctorCommand,
  runInitCommand,
  runReportCommand,
  runServeCommand,
  runStatusCommand,
} from './index.js';

function printHelp(): void {
  console.log(`backend-auditor v${CLI_VERSION}
Read-only API inventory, auth coverage, and security auditor for Node.js backends over MCP.

Usage:
  backend-auditor init    [--root <dir>] [--auth <mw1,mw2>]
  backend-auditor doctor  [--root <dir>]
  backend-auditor status  [--root <dir>]
  backend-auditor serve   [--root <dir>]
  backend-auditor report  [--root <dir>] [--format md|json|html|sarif] [--out <dir>] [--endpoint <id>]
`);
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));

  switch (parsed.command) {
    case 'init': {
      const cfgPath = await runInitCommand(parsed.root, parsed.auth);
      console.log(`Initialized backend-auditor config at: ${cfgPath}`);
      console.log(
        'Review and confirm authMiddleware in .backend-auditor/backend-auditor.config.json',
      );
      break;
    }
    case 'doctor': {
      const doc = await runDoctorCommand(parsed.root);
      console.log(`Node.js: v${doc.nodeVersion} (${doc.nodeOk ? 'OK' : 'Requires >=22'})`);
      console.log(`Project: ${doc.overview.root}`);
      console.log(`Frameworks: ${doc.overview.frameworks.join(', ')}`);
      for (const [bin, info] of Object.entries(doc.overview.scanners)) {
        console.log(
          `Scanner ${bin}: ${info.available ? `OK (${info.version ?? 'installed'})` : 'MISSING (degrades gracefully)'}`,
        );
      }
      if (!doc.overview.scanners.semgrep.available) {
        console.log('  Install Semgrep: pipx install semgrep  (or brew install semgrep)');
      }
      if (!doc.overview.scanners['osv-scanner'].available) {
        console.log(
          '  Install OSV-Scanner: brew install osv-scanner  (or go install github.com/google/osv-scanner/cmd/osv-scanner@latest)',
        );
      }
      if (!doc.overview.scanners.gitleaks.available) {
        console.log('  Install Gitleaks: brew install gitleaks  (or apt/release binary)');
      }
      break;
    }
    case 'status': {
      const status = await runStatusCommand(parsed.root);
      console.log(`Project: ${status.overview.name ?? status.overview.root}`);
      console.log(
        `Frameworks: ${status.overview.frameworks.join(', ')} (${status.overview.language})`,
      );
      console.log(
        `Endpoints: ${status.discovery.counts.total} total`,
        status.discovery.counts.byStatus,
      );
      console.log('Auth summary:', status.auth.summary);
      console.log(`Recorded findings: ${status.findings.length}`);
      if (status.discovery.limitations.length > 0) {
        console.log('Limitations:');
        for (const l of status.discovery.limitations) console.log(`  - ${l}`);
      }
      break;
    }
    case 'report': {
      const rep = await runReportCommand(parsed.root, parsed.format, parsed.out, parsed.endpointId);
      console.log(`Generated ${rep.format} report: ${rep.writtenPath ?? '(stdout)'}`);
      console.log(
        `Summary: ${rep.summary.endpoints} endpoints, ${rep.summary.findings} findings (${rep.summary.needsReviewFindings} low-confidence)`,
      );
      break;
    }
    case 'serve': {
      await runServeCommand(parsed.root);
      break;
    }
    default: {
      printHelp();
      break;
    }
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
