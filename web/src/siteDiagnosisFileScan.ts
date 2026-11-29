export interface DiagnosisFileFinding { path: string; description: string; rule: string; severity: 'high' | 'warning' }
export interface DiagnosisFileScan {
  state: 'safe' | 'attention' | 'partial' | 'failed' | 'unknown';
  label: string;
  detail: string;
  findings: DiagnosisFileFinding[];
}
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown, max: number): v is string => typeof v === 'string' && v.length <= max;
const unknownScan = (): DiagnosisFileScan => ({state:'unknown',label:'抽查结果无法核对',detail:'没有完整、可识别的文件抽查记录；未按零风险或已通过处理。',findings:[]});

export function diagnosisFileScan(value: unknown, failed = false): DiagnosisFileScan {
  if (failed) return {state:'failed',label:'文件抽查未完成',detail:'本次检查未成功读取文件，无法据此判断是否存在风险线索。',findings:[]};
  if (!object(value) || !['safe','attention','partial'].includes(String(value.status)) || !Array.isArray(value.findings) || value.findings.length > 20) return unknownScan();
  const findings: DiagnosisFileFinding[] = [];
  for (const item of value.findings) {
    if (!object(item) || !text(item.path,4096) || !text(item.description,2048) || !text(item.rule,128) || !['high','warning'].includes(String(item.severity))) return unknownScan();
    findings.push({path:item.path,description:item.description,rule:item.rule,severity:item.severity as DiagnosisFileFinding['severity']});
  }
  if (value.status === 'safe' && findings.length || value.status === 'attention' && !findings.length) return unknownScan();
  if (value.status === 'safe') return {state:'safe',label:'本次抽查未发现预设风险线索',detail:'文件权限与敏感文件检查属于有界抽查，不能代替完整代码审计。',findings};
  if (value.status === 'partial') return {state:'partial',label:'抽查范围有限',detail:'目录覆盖或结果条数达到检查边界；下面只列出本次已确认的线索。',findings};
  return {state:'attention',label:'发现需要核对的文件线索',detail:'请结合实际访问策略核对文件及目录；本报告不会自动修改、隔离或删除文件。',findings};
}
