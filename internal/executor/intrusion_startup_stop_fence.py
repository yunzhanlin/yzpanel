"""Stop-aware lease for the qualified Debian 12 legacy Actions loop."""
from fail2ban.server.jail import Jail


class _StartupStopFence:
    _paths = {
        'actions.py': '8bc7022f5bbeb9a52aaa5e2ac56d5c2d58dbe19b95fd640c16ac71854159964b',
        'jail.py': '1bdfe8b5177e30beb1b15a6a50699f9e8ef6018a9fd45baddb606c6e4021aff9',
        'jailthread.py': '52df34de58c420cebc759f7dcc394ee1141b9b6902ba4c97bd576db95ef86d5d',
        'server.py': 'a63b6562e6792211b1b930c1d43200d72e65224c9f9632b5b0db47eb7c528429',
    }
    _methods = ('_Actions__checkBan', '_Actions__checkUnBan')

    def __init__(self, jail):
        if _version.version != '1.0.2' or type(jail) is not Jail or type(jail.actions) is not Actions:
            raise ValueError('unqualified Fail2ban stop loop')
        self.jail, self.actions = jail, jail.actions
        self.filter = jail.filter
        self.drained = threading.Event()
        self.released = threading.Event()
        self.wrappers = {}

    def _verify_sources(self):
        directory = pathlib.Path('/usr/lib/python3/dist-packages/fail2ban/server')
        for name, expected in self._paths.items():
            fd = os.open(directory / name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not 0 < info.st_size <= 128 << 10:
                    raise ValueError('unsafe Fail2ban stop source')
                raw = file.read((128 << 10) + 1)
                if len(raw) != info.st_size or hashlib.sha256(raw).hexdigest() != expected:
                    raise ValueError('unqualified Fail2ban stop source: ' + name)

    def install(self):
        self._verify_sources()
        if self.actions.active is not True or self.filter.active is not True or self.actions.idle:
            raise ValueError('original Fail2ban jail is not processing')
        methods = self.actions.__dict__
        if self.wrappers or any(name in methods for name in self._methods):
            raise ValueError('original Fail2ban action loop already wrapped')
        for name in self._methods:
            original = getattr(self.actions, name)

            def freeze(*args, original=original):
                if self.released.is_set() and self.actions.active is True:
                    return original(*args)
                if threading.current_thread() is not self.actions:
                    raise RuntimeError('Fail2ban membership is leased for service handoff')
                # The same upstream Actions thread has returned from any
                # previously selected check. Leave the jail queue intact.
                self.drained.set()
                self.released.wait(.025)
                return 0

            self.wrappers[name] = freeze
        methods.update(self.wrappers)

    def stopping(self):
        return self.actions.active is False and self.filter.active is False

    def release(self):
        if self.actions.active is True:
            # Restore only the exact attributes installed by this fence.
            # Already selected wrapper calls can resume via the originals.
            methods = self.actions.__dict__
            for name, wrapper in self.wrappers.items():
                if methods.get(name) is wrapper:
                    del methods[name]
            self.released.set()
        # The upstream stop path calls checkBan once after active becomes
        # false. Keep that call suppressed, then let flush/stopActions run.


class _StartupStopLease(_CurrentMembershipLease):
    def __init__(self, jail, channel, deadline, peer_pidfd, frame, finish):
        super().__init__(jail.actions.banManager, channel, deadline, peer_pidfd, frame, finish)
        self.stop_fence = _StartupStopFence(jail)
        self.stop_lock = threading.Lock()
        self.stop_armed = False

    def _acquire(self, name, lock):
        if name == 'native':
            with self.stop_lock:
                if self.finished:
                    raise TimeoutError('startup stop lease was released')
                self.stop_fence.install()
            remaining = min(4.0, (self.deadline - _gate_clock()) / 1e9)
            if remaining <= 0 or not self.stop_fence.drained.wait(remaining):
                raise TimeoutError('original Fail2ban action loop did not drain')
        super()._acquire(name, lock)

    def _arm_stop(self):
        with self.stop_lock:
            if (self.finished or self.stop_armed or set(self.held) != {'native', 'membership'}
                    or self.stop_fence.actions.active is not True or self.stop_fence.filter.active is not True
                    or self.deadline - _gate_clock() < 8_000_000_000):
                raise ValueError('original Fail2ban stop lease cannot arm')
            self.stop_armed = True

    def _watch(self):
        while not self.cancelled.is_set():
            left = self.deadline - _gate_clock()
            if left <= 0:
                self._finish('deadline')
                return
            with self.stop_lock:
                armed = self.stop_armed
            if armed:
                if self.stop_fence.stopping():
                    self._finish('original_jail_stopping')
                    return
                self.cancelled.wait(min(.025, left / 1e9))
                continue
            ready, _, _ = select.select([self.peer_pidfd], [], [], min(.025, left / 1e9))
            if ready:
                self._finish('peer_process_gone')

    def _finish(self, reason):
        with self.stop_lock:
            if self.finished:
                return
            if self.stop_armed and not self.stop_fence.stopping() and _gate_clock() < self.deadline:
                return
            self.stop_fence.release()
            super()._finish(reason)
