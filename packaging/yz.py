#!/usr/bin/python3
"""YZPanel local root toolbox. No website/database service commands."""
import argparse
import contextlib
import getpass
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
import uuid

PANEL = '/opt/panel/current/bin/panel'
BASE = 'http://127.0.0.1:19100'
UPDATER = '/usr/local/sbin/yzpanel-update'
SERVICES = ['panel.service', 'panel-gateway.service']
ACTIONS = {
 '1': ('重启面板', 'restart'), '2': ('停止面板', 'stop'),
 '3': ('启动面板', 'start'), '4': ('重载面板配置', 'reload'),
 '5': ('修改面板密码', 'password'), '6': ('修改面板用户名', 'username'),
 '8': ('修改面板端口', 'port'), '10': ('清除面板登录限制', 'unlock'),
 '12': ('取消面板域名绑定', 'unbind-domain'), '13': ('取消面板IP访问限制', 'unrestrict-ip'),
 '14': ('查看面板登录信息', 'info'), '22': ('查看面板错误日志', 'logs'),
 '24': ('关闭动态口令认证', 'disable-totp'), '26': ('检查面板更新', 'check'),
 '27': ('在线更新面板', 'update'), '28': ('查看面板状态', 'status'),
 '29': ('重新生成安全入口', 'entry'), '30': ('查看更新任务', 'update-status'),
}
ALIASES = {name: name for _, name in ACTIONS.values()}
ALIASES.update({'default': 'info', 'version': 'version'})


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, timeout=60, **kwargs)


def local(action, **body):
    result = command([PANEL, '--toolbox', action], input=json.dumps(body), capture_output=True)
    # Errors never include request bodies or passwords.
    return json.loads(result.stdout)


def info():
    return local('info')


def choose_user():
    names = info()['usernames']
    if not names:
        raise ValueError('没有管理员账户，请先完成面板安装')
    if len(names) == 1:
        print('管理员：' + names[0])
        return names[0]
    print('管理员：' + '、'.join(names))
    name = input('选择管理员：').strip()
    if name not in names:
        raise ValueError('指定管理员不存在')
    return name


class LocalAPI:
    """A 90-second, audited local-root session; fixed loopback and no redirects."""
    def __init__(self, username):
        self.proof = local('session', username=username)
        class RejectRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                raise ValueError('本机API不接受重定向')
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}), RejectRedirect())

    def call(self, path, body=None, method=None):
        if not path.startswith('/api/') or '?' in path or '#' in path:
            raise ValueError('无效本机API路径')
        request = urllib.request.Request(BASE + path,
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={'Content-Type': 'application/json', 'Origin': BASE,
                'Cookie': 'panel_session=' + self.proof['token'], 'X-CSRF-Token': self.proof['csrf']})
        try:
            with self.http.open(request, timeout=65) as response:
                data = response.read(1048577)
                if len(data) > 1048576:
                    raise ValueError('本机API回复超出限制')
                return json.loads(data)
        except urllib.error.HTTPError as error:
            detail = error.read(4096).decode('utf-8', 'replace')
            raise ValueError('面板操作未确认：HTTP ' + str(error.code) + ' ' + detail) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            raise ValueError('连接中断，未自动重试；请先查看当前状态') from None

    def close(self):
        # Revoke directly even if Core has restarted/stopped; never leave tokens
        # in argv, files, history or the user's terminal.
        try:
            local('revoke-session', value=self.proof['token'])
        except (ValueError, OSError, subprocess.SubprocessError):
            # An admitted update may already hold the release handoff lock.
            # Do not turn that into a failed update or edit the moving DB.
            # The original session always has a hard 90-second expiry.
            pass


@contextlib.contextmanager
def api():
    client = LocalAPI(choose_user())
    try:
        yield client
    finally:
        client.close()


def confirm(text, yes=False):
    if yes:
        return True
    if not sys.stdin.isatty():
        raise ValueError('此操作需要交互终端确认')
    return input(text + ' [y/N]：').strip().lower() == 'y'


def urls(access):
    result = []
    entry = access['http_entry']
    if not re.fullmatch(r'[A-Za-z0-9]{8,10}', entry):
        raise ValueError('当前安全入口无效，未生成猜测地址')
    if access['http_enabled']:
        result.append('http://' + access['http_ip'] + ':' + str(access['http_port']) + '/' + entry + '/')
    if access['https_enabled']:
        # HTTPS currently has its own host-bound root route.
        result.append('https://' + access['domain'] + ':' + str(access['port']) + '/')
    return result


def show_info():
    value = info()
    print('面板管理员：' + '、'.join(value['usernames']))
    if sys.stdout.isatty():
        for url in urls(value['access']):
            print('面板地址：' + url)
    else:
        print('安全入口仅在交互终端显示')
    print('密码不回显，输入 yz 5 修改')


def change_access(action, yes):
    with api() as client:
        original = client.call('/api/panel-access')
        candidate = dict(original)
        if action == 'port':
            if not original['http_enabled'] and not original['https_enabled']:
                raise ValueError('尚未启用公网入口，请先在面板设置启用')
            kind = 'HTTP' if original['http_enabled'] else 'HTTPS'
            if original['http_enabled'] and original['https_enabled']:
                kind = input('修改哪个入口的端口？[http/https]：').strip().upper()
                if kind not in ('HTTP', 'HTTPS'):
                    raise ValueError('请选择 http 或 https')
            raw = input('新端口（1024–65535）：').strip()
            if not re.fullmatch(r'[0-9]{4,5}', raw) or not 1024 <= int(raw) <= 65535:
                raise ValueError('端口无效')
            candidate['http_port' if kind == 'HTTP' else 'port'] = int(raw)
        elif action == 'unbind-domain':
            if not original['http_enabled']:
                raise ValueError('请先启用HTTP安全入口，再取消域名绑定')
            candidate.update(domain='', https_enabled=False, certificate_id='')
        elif action == 'unrestrict-ip':
            candidate['allowed_cidrs'] = []
        elif action == 'entry':
            import secrets
            alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
            candidate['http_entry'] = ''.join(secrets.choice(alphabet) for _ in range(10))
        if candidate == original:
            print('当前设置无需修改'); return
        if not confirm('确认修改面板入口配置' + ('并关闭面板HTTPS' if action == 'unbind-domain' and original['https_enabled'] else '') + '？', yes):
            print('已取消'); return
        # Same preview/apply/commit/rollback as the settings page; never edit
        # nginx, firewall, or panel_access directly or replay an uncertain PUT.
        client.call('/api/panel-access/preview', candidate)
        applied = client.call('/api/panel-access', candidate, 'PUT')
        print('设置已保存')
        if sys.stdout.isatty():
            for url in urls(applied):
                print('面板地址：' + url)


def service(action, yes):
    if action in ('stop', 'restart', 'reload'):
        if info().get('busy_reason'):
            raise ValueError('存在未完成任务，暂不停止/重载面板')
    if not confirm('确认' + {'stop':'停止','start':'启动','restart':'重启','reload':'重载'}[action] + '面板？', yes):
        print('已取消'); return
    # Only Core and independent panel gateway. Never nginx/php/mysql/ssh.
    args = ['/usr/bin/systemctl', 'restart' if action == 'reload' else action]
    args += ['panel.service'] if action == 'reload' else SERVICES
    command(args)
    print('面板操作已完成')


def run(action, yes=False):
    if action in ('start', 'stop', 'restart', 'reload'):
        service(action, yes)
    elif action == 'status':
        command(['/usr/bin/systemctl', '--no-pager', 'show', *SERVICES, '-p', 'Id', '-p', 'ActiveState', '-p', 'SubState'])
    elif action == 'info':
        show_info()
    elif action == 'version':
        text = pathlib.Path('/etc/panel-release').read_text()
        match = re.search(r'^(?:PANEL_VERSION|version)=([A-Za-z0-9.+_-]+)$', text, re.M)
        print(match.group(1) if match else '版本信息不可读取')
    elif action == 'logs':
        command(['/usr/bin/journalctl', '--no-pager', '-u', 'panel.service', '-u', 'panel-executor.service', '-u', 'panel-gateway.service', '-p', 'warning', '-n', '80'])
    elif action in ('password', 'username', 'disable-totp'):
        if not sys.stdin.isatty():
            raise ValueError('账户修改需要交互终端，密码不接受命令行参数')
        username = choose_user()
        value = ''
        if action == 'password':
            value = getpass.getpass('新密码（12–72字节）：')
            if value != getpass.getpass('再次输入新密码：'):
                raise ValueError('两次密码不一致')
        elif action == 'username':
            value = input('新用户名：').strip()
        if confirm('确认修改该管理员账户并撤销其现有会话？', yes):
            local(action, username=username, value=value)
            print('账户已更新')
    elif action in ('port', 'unbind-domain', 'unrestrict-ip', 'entry'):
        if not sys.stdin.isatty():
            raise ValueError('入口修改需要交互终端')
        change_access(action, yes)
    elif action == 'unlock':
        if confirm('确认清除面板登录频率限制？', yes):
            with api() as client:
                client.call('/api/panel-access/login-limits/reset', {})
            print('面板登录限制已清除')
    elif action in ('check', 'update-status'):
        result = command([UPDATER, 'check' if action == 'check' else 'status'], capture_output=True)
        value = json.loads(result.stdout)
        if action == 'check':
            print('当前版本：' + value['current'])
            print('可用版本：' + value['version'] if value['update_available'] else '当前已是最新版本')
        else:
            job = value.get('job')
            print('任务：' + job['id'] + ' / ' + job['phase'] if job else '暂无更新任务')
    elif action == 'update':
        # Use the normal authenticated settings API and its active-job gate.
        with api() as client:
            selected = client.call('/api/panel-update/check')
            if not selected['update_available']:
                print('当前已是最新版本'); return
            if selected.get('blocked_reason'):
                raise ValueError(selected['blocked_reason'])
            print(selected['current'] + ' → ' + selected['version'])
            if not confirm('确认仅更新面板？', yes):
                print('已取消'); return
            request = uuid.uuid4().hex
            print('更新请求：' + request)
            try:
                result = client.call('/api/panel-update', {'request_id': request, 'current': selected['current'], 'version': selected['version']})
            except ValueError:
                # Exactly one POST; never turn a lost response into another job.
                print('提交结果待核对，请用 yz 30 查看原更新任务')
                raise
            print('原更新任务：' + result['job']['id'] + ' / ' + result['job']['phase'])
    else:
        raise ValueError('未知功能')


def main(argv=None):
    parser = argparse.ArgumentParser(description='YZPanel 命令行工具箱，直接输入 yz 打开菜单')
    parser.add_argument('action', nargs='?', help='菜单编号或 start/stop/restart/status/info/check/update')
    parser.add_argument('--yes', action='store_true', help='确认所选操作（密码仍需在终端输入）')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.exit(1, '请使用 root 或 sudo yz\n')
    if args.action:
        action = ACTIONS.get(args.action, ('', ALIASES.get(args.action)))[1]
        if not action:
            parser.error('未知功能编号或命令')
        run(action, args.yes); return
    if not sys.stdin.isatty():
        parser.exit(1, '交互菜单需要终端；可使用 yz status / yz check\n')
    while True:
        print('\n============= YZPanel 工具箱 =============')
        for number, (label, _) in ACTIONS.items():
            print('  [' + number + '] ' + label)
        print('  [0] 退出\n=========================================')
        choice = input('请选择功能编号：').strip()
        if choice == '0':
            return
        if choice not in ACTIONS:
            print('请输入菜单中的功能编号'); continue
        try:
            run(ACTIONS[choice][1])
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            # Child stderr is bounded and cannot include the stdin request.
            print('操作失败：' + (error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)), file=sys.stderr)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print('操作失败：' + (error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) and error.stderr else str(error)), file=sys.stderr)
        sys.exit(1)
    except (EOFError, KeyboardInterrupt):
        print('\n已退出')
