export function wafCapabilities(version: string | undefined, installed = false, apache = false) {
  const known = installed && !apache;
  return {
    ccObservation: known && ["2.3.0", "2.4.0", "2.5.0", "2.5.1", "2.5.2", "2.6.0", "2.6.1", "2.6.2", "2.7.0"].includes(version || ""),
    bodyRotation: known && ["2.4.0", "2.5.0", "2.5.1", "2.5.2", "2.6.0", "2.6.1", "2.6.2", "2.7.0"].includes(version || ""),
    bodyRetention: known && ["2.5.0", "2.5.1", "2.5.2", "2.6.0", "2.6.1", "2.6.2", "2.7.0"].includes(version || ""),
  };
}
