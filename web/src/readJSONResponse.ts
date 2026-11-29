function responseError(status: number): string {
  if (status === 502 || status === 503 || status === 504)
    return `面板服务暂不可用（HTTP ${status}），请稍后重试。`;
  if (status === 401) return "会话已失效，请重新登录。";
  if (status === 403) return "请求被拒绝，请核对权限或刷新页面后重试。";
  if (status === 404) return "请求入口不存在，请核对完整面板地址或刷新页面。";
  return `服务器请求失败（HTTP ${status}），请稍后重试。`;
}

export class PanelResponseError extends Error {
  readonly status: number;
  readonly requestNotAccepted: boolean;

  constructor(status: number, message: string, requestNotAccepted = false) {
    super(message);
    this.status = status;
    this.requestNotAccepted = requestNotAccepted;
  }
}

export async function readJSONResponse<T>(response: Response): Promise<T> {
  if (response.status === 502 || response.status === 503 || response.status === 504)
    throw new PanelResponseError(response.status, responseError(response.status));
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    if (!response.ok) throw new PanelResponseError(response.status, responseError(response.status));
    throw new Error("服务器响应格式异常，请刷新页面或稍后重试。");
  }
  if (!response.ok) {
    const message = data !== null && typeof data === "object" && !Array.isArray(data)
      ? (data as { error?: unknown }).error : undefined;
    const rejected = data !== null && typeof data === "object" && !Array.isArray(data)
      && (data as {request_not_accepted?: unknown}).request_not_accepted === true;
    throw new PanelResponseError(response.status, typeof message === "string" && message.trim()
      ? message : responseError(response.status), rejected);
  }
  if (data === null || typeof data !== "object")
    throw new Error("服务器响应格式异常，请刷新页面或稍后重试。");
  return data as T;
}

export async function fetchPanelResponse(
  input: RequestInfo | URL,
  init?: RequestInit,
): Promise<Response> {
  try {
    return await fetch(input, init);
  } catch (error) {
    if ((error as { name?: string })?.name === "AbortError")
      throw new Error("请求已取消，请重新操作。");
    throw new Error("无法连接面板，请检查网络后重试。");
  }
}
