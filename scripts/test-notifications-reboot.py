#!/usr/bin/env python3
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

instance = os.environ.get("PANEL_VM", "panel-install-x86")
lima = DEV / "tools/lima/bin/limactl"
ssh_config = DEV / f"lima/{instance}/ssh.config"


def ssh(*args):
    return subprocess.run(["ssh", "-F", str(ssh_config), "lima-" + instance, shlex.join(args)], text=True, capture_output=True, check=True)


p = PanelClient()
before_boot = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
p.api("/notifications/read-all", {})
before = p.api("/notifications?limit=100")
before_settings = p.api("/notification-settings")
before_state = {item["source"] + ":" + item["source_id"]: item.get("read_at", 0) for item in before["notifications"]}
assert before_state and all(before_state.values())
p.close()
env = {**os.environ, "LIMA_HOME": str(DEV / "lima")}
subprocess.run([str(lima), "stop", instance], check=True, env=env, capture_output=True, text=True, timeout=120)
subprocess.run([str(lima), "start", "--tty=false", instance], check=True, env=env, capture_output=True, text=True, timeout=180)
after_boot = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
assert before_boot != after_boot

sock = socket.socket()
forwarding = sock.connect_ex(("127.0.0.1", 19129)) == 0
sock.close()
if not forwarding:
    subprocess.run(["ssh", "-F", str(ssh_config), "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-fN", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-" + instance], check=True)

p = None
for _ in range(150):
    try:
        p = PanelClient()
        break
    except Exception:
        time.sleep(.4)
if p is None:
    raise RuntimeError("panel unavailable after reboot")
after = p.api("/notifications?limit=100")
after_settings = p.api("/notification-settings")
after_state = {item["source"] + ":" + item["source_id"]: item.get("read_at", 0) for item in after["notifications"]}
assert after["unread"] == 0 and after_state == before_state
assert after_settings == before_settings
report = {"checks": ["whole-machine boot ID changed", "notification identities survived reboot without duplication", "persisted read state and zero unread count survived reboot", "notification policy and revision survived reboot"], "notification_count": len(after_state), "policy_revision": after_settings["revision"]}
(ROOT / ".local/m27-notifications-reboot-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({"ok": True, "checks": len(report["checks"]), "notifications": len(after_state)}, ensure_ascii=False))
