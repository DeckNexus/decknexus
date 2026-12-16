import { loadConfig } from './lib/config';
import { HeadscaleClient } from './lib/headscale';
import { logger } from './lib/logger';
import { startExpiryNotifier } from './lib/notifications';
import { startPolicyReconciler } from './lib/policy';

/** Fail-fast config validation + policy reconciler start (WS1 §4.1, WS2 §5.4). */
const cfg = loadConfig(); // throws ConfigError on invalid explicit values
if (!cfg.headscaleApiKey) {
  logger.warn('Headscale API key not configured; policy sync is disabled', { policySync: 'disabled' });
}
if (cfg.authMode === 'ldap' && (!cfg.ldapBindDn || !cfg.ldapBindPassword)) {
  logger.warn('LDAP service bind credentials missing; directory operations will fail closed', {});
}
startPolicyReconciler(cfg);
try {
  startExpiryNotifier(cfg, () => new HeadscaleClient(cfg).listNodes());
} catch (err) {
  logger.warn('expiry notifier failed to start', { error: err });
}
logger.info('decknexus started', {
  version: cfg.buildVersion,
  commit: cfg.buildCommit || undefined,
  authMode: cfg.authMode,
});
