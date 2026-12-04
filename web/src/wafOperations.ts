export interface WafTimedBan {
  id: string;
  site_id: string;
  ip: string;
  expires_at: string;
  revoked?: boolean;
}

export interface WafRegionalRule {
  id: string;
  site_id?: string;
  areas: string[];
  action: "block" | "observe";
  enabled: boolean;
}

export interface WafOperations {
  temporary_bans?: WafTimedBan[];
  region_release?: string;
  regions?: WafRegionalRule[];
}
