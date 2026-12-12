const registryCategoryMap: Record<string, string[]> = {
  web: ["nginx", "apache", "openlitespeed", "php-85", "php-84", "php-83", "php-82", "php-81", "php-80"],
  database: ["mysql", "mongodb", "redis", "memcached", "elasticsearch"],
  building: ["phpmyadmin", "pure-ftpd", "website-analytics", "website-statistics-v2", "site-diagnosis", "load-balance"],
  protection: ["nginx-waf", "apache-waf", "enterprise-tamper-proof", "website-tamper-proof", "php-code-security", "system-hardening", "anti-intrusion", "network-threat-detection", "file-monitor", "daily-report"],
  tools: ["rabbitmq", "pm2-manager", "docker-manager", "files-sync", "mobile", "platform-ops", "nfs-manager"],
};
export function registryStoreCategory(app: { id: string }) {
  return Object.keys(registryCategoryMap).find(category => registryCategoryMap[category].includes(app.id)) ?? "system";
}

const firstStoreApps = ["nginx", "php-85", "mysql", "redis", "website-analytics", "nginx-waf"];

export function storeAppPriority(id: string): number {
  const index = firstStoreApps.indexOf(id);
  return index < 0 ? firstStoreApps.length : index;
}
