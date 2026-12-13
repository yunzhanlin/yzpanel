export function localForwardCommand(host: string, user: string, sshPort: number | undefined, local: number | undefined, remote: number) {
  const name = host.trim(), account = user.trim();
  const port = (n: number | undefined) => Number.isSafeInteger(n) && n! > 0 && n! <= 65535;
  if (!port(local) || !port(remote) || (sshPort !== undefined && !port(sshPort))) return "";
  if (name.length > 253 || !name.split(".").every(part => /^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?$/.test(part))) return "";
  if (account && !/^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$/.test(account)) return "";
  const options = sshPort ? " -p " + sshPort : "";
  return "ssh -N -o ExitOnForwardFailure=yes" + options + " -L 127.0.0.1:" + local + ":127.0.0.1:" + remote + " " + (account ? account + "@" : "") + name;
}
