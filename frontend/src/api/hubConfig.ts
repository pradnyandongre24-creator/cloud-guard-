// frontend/src/api/hubConfig.ts
// Shared helper allowing 1-click switching between Local Hub (:8001) and Live AWS EC2 (13.126.201.190:8001)

const STORAGE_KEY = 'cloudguard_hub_target';

export type HubTargetMode = 'local' | 'aws';

export function getHubTargetMode(): HubTargetMode {
  if (typeof window === 'undefined') return 'local';
  const saved = window.localStorage.getItem(STORAGE_KEY);
  return saved === 'aws' ? 'aws' : 'local';
}

export function setHubTargetMode(mode: HubTargetMode): void {
  if (typeof window === 'undefined') return;
  window.localStorage.setItem(STORAGE_KEY, mode);
}

export function getLocalHubOrigin(): string {
  if (typeof window === 'undefined') return 'http://127.0.0.1:8001';
  const port = window.location.port;
  return port && port !== '80' && port !== '443'
    ? `http://${window.location.hostname}:8001`
    : 'http://127.0.0.1:8001';
}

export function getHubOrigin(): string {
  if (typeof window === 'undefined') return 'http://127.0.0.1:8001';
  if (getHubTargetMode() === 'aws') {
    return 'http://13.126.201.190:8001';
  }
  const port = window.location.port;
  return port && port !== '80' && port !== '443'
    ? `http://${window.location.hostname}:8001`
    : '';
}

export function getHubCandidateOrigins(): string[] {
  const primary = getHubOrigin();
  const local = getLocalHubOrigin();
  return primary && primary !== local ? [primary, local] : [primary || local];
}
