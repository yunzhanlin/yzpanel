export interface SecurityReadState {
  loading: boolean;
  settled: boolean;
  gaps: string[];
  count: number;
  kind: "advice" | "alerts";
}

// A successful empty result is different from an unfinished or incomplete read.
export function securityReadSummary(state: SecurityReadState) {
  if (state.loading || !state.settled) return {
    incomplete: true,
    header: state.loading ? "读取中" : "待检查",
    title: state.loading ? "正在读取安全数据" : "尚未检查",
    detail: "本次检查结果尚未确认，请等待数据读取完成。",
  };
  if (state.gaps.length) return {
    incomplete: true,
    header: state.count ? `${state.count} 项 · 检查不完整` : "检查不完整",
    title: "检查结果不完整",
    detail: `未完成检查：${state.gaps.join("、")}。已读取的结果仍可查看。`,
  };
  return {
    incomplete: false,
    header: state.count ? `${state.count} 项` : state.kind === "advice" ? "暂无建议" : "暂无告警",
    title: state.kind === "advice" ? "未发现当前检查项风险" : "暂无安全告警",
    detail: state.kind === "advice"
      ? "根据已读取的防火墙、SSH、证书和上次网站目录扫描结果生成。"
      : "根据已读取的面板登录记录和当前配置建议生成。",
  };
}
