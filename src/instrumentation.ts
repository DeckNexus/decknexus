/**
 * Startup hook (WS2 §5.4): validate config fail-fast and start the policy
 * reconciler (WS1 §4.1). Runs once per server process.
 */
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  const { loadConfig } = await import('./lib/config');
  const { logger } = await import('./lib/logger');
  const cfg = loadConfig(); // throws ConfigError on invalid explicit values
  if (!cfg.headscaleApiKey) {
    logger.warn('Headscale API key not configured; policy sync is disabled', {
      policySync: 'disabled',
    });
  }
  if (cfg.authMode === 'ldap' && (!cfg.ldapBindDn || !cfg.ldapBindPassword)) {
    logger.warn('LDAP service bind credentials missing; directory operations will fail closed', {});
  }
  const { startPolicyReconciler } = await import('./lib/policy');
  startPolicyReconciler(cfg);
  logger.info('decknexus started', {
    version: cfg.buildVersion,
    commit: cfg.buildCommit || undefined,
    authMode: cfg.authMode,
  });
}
