export interface WebsitePreviewReceipt { config_sha: string; revision: number; candidate_sha?: string }
export async function saveWebsiteConfiguration<T>(
  request: { siteId: string; revision: number; settings: T },
  io: {
    current: () => boolean;
    preview: (body: { settings: T; expected_revision: number }) => Promise<WebsitePreviewReceipt>;
    commit: (body: { settings: T; expected_revision: number; expected_config_sha: string; expected_candidate_sha?: string }) => Promise<{job_id:string}>;
  },
): Promise<{job_id:string}> {
  // Freeze exactly what the user saved. A later edit or another open site may
  // never be combined with the digest returned for this configuration.
  const original = JSON.parse(JSON.stringify(request)) as typeof request;
  const current = () => { if (!io.current()) throw new Error('设置已变化，请重新保存'); };
  current();
  const preview = await io.preview({ settings: original.settings, expected_revision: original.revision });
  current();
  if (preview.revision !== original.revision || !/^[a-f0-9]{64}$/.test(preview.config_sha)) throw new Error('配置校验结果无效，请重新保存');
  if (preview.candidate_sha !== undefined && !/^[a-f0-9]{64}$/.test(preview.candidate_sha)) throw new Error('候选配置校验结果无效，请重新保存');
  return io.commit({ settings: original.settings, expected_revision: original.revision, expected_config_sha: preview.config_sha, ...(preview.candidate_sha ? { expected_candidate_sha: preview.candidate_sha } : {}) });
}
