export interface RebootProof {
  password: string;
  code: string;
  confirmation: string;
}

export interface RebootGrant {
  token: string;
  expires_at: number;
  elevated: boolean;
  user: string;
  purpose?: string;
}

export interface RebootSession {
  id: string;
  user: string;
  running: boolean;
  purpose?: string;
}

export interface RebootTransport<G extends RebootGrant, S extends RebootSession> {
  hostname(): Promise<string>;
  authorize(proof: RebootProof): Promise<G>;
  create(grant: G): Promise<S>;
  input(session: S, grant: G, command: string): Promise<unknown>;
  close(session: S, grant: G): Promise<unknown>;
}

// Never interpolate the hostname, credentials, or form input into a shell command.
// Replacing the fresh shell also avoids leaving a reusable shell after a failed reboot.
export const hostRebootCommand = "exec /usr/bin/systemctl reboot\r";
export const hostRebootPurpose = "host-reboot";

export function createHostRebootAttempt<G extends RebootGrant, S extends RebootSession>(
  hostname: string,
  transport: RebootTransport<G, S>,
  active: () => boolean,
) {
  let busy = false;
  let commandAttempted = false;

  function requireActive() {
    if (!active()) throw new Error("操作已取消，未发送重启命令。");
  }

  return async (proof: RebootProof) => {
    if (busy) throw new Error("正在处理重启请求，请勿重复提交。");
    if (commandAttempted)
      throw new Error("重启请求已经提交或结果不明，请先核对服务器状态，不得自动重发。");
    if (!hostname || !proof.password || proof.confirmation !== "REBOOT")
      throw new Error("请输入当前管理员密码和 REBOOT 确认重启。");

    busy = true;
    let grant: G | undefined;
    let session: S | undefined;
    try {
      requireActive();
      if (await transport.hostname() !== hostname)
        throw new Error("当前服务器已变化，请重新核对重启目标。");
      requireActive();
      grant = await transport.authorize(proof);
      if (!grant.elevated || grant.user !== "root" || !grant.token || grant.purpose !== hostRebootPurpose ||
          !Number.isFinite(grant.expires_at) || grant.expires_at <= Date.now() / 1000 + 5)
        throw new Error("专用重启授权无效，请核对服务端版本，未发送重启命令。");
      requireActive();
      session = await transport.create(grant);
      if (!session.id || session.user !== "root" || !session.running || session.purpose !== hostRebootPurpose)
        throw new Error("独立 Root 会话状态无效，未发送重启命令。");
      requireActive();
      if (await transport.hostname() !== hostname)
        throw new Error("当前服务器已变化，未发送重启命令。");
      requireActive();

      // A lost input response cannot distinguish a dropped command from an
      // accepted command followed by shutdown. Both outcomes prohibit replay.
      commandAttempted = true;
      try {
        await transport.input(session, grant, hostRebootCommand);
        return { state: "submitted" as const, session, grant };
      } catch {
        return { state: "uncertain" as const, session, grant };
      }
    } catch (error) {
      if (session?.id && grant && !commandAttempted) {
        try { await transport.close(session, grant); }
        catch {
          throw new Error("未发送重启命令，但独立 Root 会话关闭未确认；请先核对会话或等待其闲置回收。");
        }
      }
      throw error;
    } finally {
      busy = false;
    }
  };
}
