/**
 * Startup hook (WS2 §5.4). Node-only work lives in instrumentation-node.ts
 * so the Edge bundle never traces Node built-ins.
 */
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    await import('./instrumentation-node');
  }
}
