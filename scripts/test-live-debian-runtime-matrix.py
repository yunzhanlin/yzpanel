#!/usr/bin/env python3
"""Run the side-by-side Nginx, PHP and MySQL smoke matrix on the target host."""
import json
import os
import pathlib
import subprocess
import time
from panel_client import PanelClient

report_path = pathlib.Path(os.environ.get('PANEL_MATRIX_REPORT', '/root/panel-stage/runtime-matrix.json'))
releases = [
    ('nginx-1.30.4', 'nginx', '1.30.4'),
    ('nginx-1.31.5', 'nginx', '1.31.5'),
    ('php-8.2.33', 'php', '8.2.33'),
    ('php-8.4.25', 'php', '8.4.25'),
    ('mysql-8.4.11', 'mysql', '8.4.11'),
    ('mysql-8.0.46', 'mysql', '8.0.46'),
]
report = {'os_release': pathlib.Path('/etc/os-release').read_text().splitlines(), 'results': [], 'started_at': time.time()}
p = PanelClient()
try:
    catalog = p.api('/runtimes')['catalog']
    docker = next(item for item in catalog if item['family'] == 'docker')
    report['docker_state'] = docker['state']
    for release, family, version in releases:
        available = os.statvfs('/')
        free_gb = available.f_bavail * available.f_frsize / (1024 ** 3)
        if free_gb < 5:
            raise RuntimeError(f'less than 5 GiB free before {release}')
        print(f'START {release}; free={free_gb:.1f} GiB', flush=True)
        job_id = p.api('/runtimes/install', {'release_id': release})['job_id']
        job = p.wait(job_id, timeout=5400)
        runtime = next(item for item in p.api('/runtimes')['installed'] if item['id'] == release)
        assert runtime['status'] == 'installed' and runtime['architecture'] == 'amd64', runtime
        binary = pathlib.Path(runtime['binary'])
        assert binary.is_file() and str(binary).startswith('/opt/panel/runtimes/'), runtime
        env = dict(os.environ)
        if family == 'mysql':
            prefix = binary.parents[1]
            env['LD_LIBRARY_PATH'] = str(prefix / 'lib/private') + ':' + str(prefix / 'lib')
            args = [str(binary), '--no-defaults', '--version']
        elif family == 'nginx':
            args = [str(binary), '-V']
        else:
            args = [str(binary), '-v']
        process = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30, check=True)
        output = process.stdout + process.stderr
        assert version in output, (release, output)
        report['results'].append({'release': release, 'job_id': job_id, 'status': job['state'], 'binary': str(binary), 'version_output': output.splitlines()[0], 'free_gb_after': round(free_gb, 1)})
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        print(f'PASS {release}', flush=True)
    report['completed_at'] = time.time()
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print('LIVE RUNTIME MATRIX PASSED', flush=True)
finally:
    p.close()
