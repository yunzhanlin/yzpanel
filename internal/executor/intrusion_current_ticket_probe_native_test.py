"""Test-only real Debian ABI; synthetic tickets, no SSH or kernel protection."""
import logging
import sqlite3
import sys

from fail2ban.server.banmanager import BanManager
from fail2ban.server.server import Server
from fail2ban.server.ticket import BanTicket

logging.basicConfig(level=logging.CRITICAL)
_current_ticket_qualified_sources()
root = pathlib.Path(sys.argv[1])
assert root.is_absolute() and root.is_dir()

def denied(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("unknown metadata was admitted")

# A real, unstarted manager also proves the read does not expire/purge rows.
manager = BanManager()
item = BanTicket("127.0.0.81", int(time.time()) - 2 + .6884)
item.setBanTime(600)
item.setBanCount(6, always=True)
item.banned, item.restored = True, True
assert manager.addBanTicket(item) and item.getBanCount() == 7
before = dict(manager._BanManager__banList)
first = json.loads(capture_current_ticket_metadata(manager, "a" * 32))
assert first["rows"][0]["start"] == item.getTime() and first["rows"][0]["bancount"] == 7
assert before == manager._BanManager__banList and first["rows"][0]["object_id"] == id(item)
denied(lambda: capture_current_ticket_metadata(manager, "bad"))
denied(lambda: capture_current_ticket_metadata(object(), "a" * 32))
held, release = threading.Event(), threading.Event()
def hold():
    with manager._BanManager__lock:
        held.set()
        assert release.wait(3)
worker = threading.Thread(target=hold)
worker.start()
assert held.wait(2)
try:
    denied(lambda: capture_current_ticket_metadata(manager, "c" * 32))
finally:
    release.set()
    worker.join(2)
assert not worker.is_alive()
item.setTime(int(time.time()) - 700 + .6884)
expired = json.loads(capture_current_ticket_metadata(manager, "d" * 32))
assert expired["rows"][0]["end"] < time.time() and manager._BanManager__banList == before
assert expired["rows"][0]["object_id"] == id(item)
item.setTime(first["rows"][0]["start"])
item.setBanCount(0, always=True)
denied(lambda: capture_current_ticket_metadata(manager, "e" * 32))
item.setBanCount(7, always=True)

# The actual stock Server/Transmitter/Jail/Actions run inside the private QA
# process. No actions or log paths are configured, and no listener is opened.
install_current_ticket_metadata_query()
denied(install_current_ticket_metadata_query)
server = Server()
server.setDatabase(str(root / "fixture.sqlite"))
server.addJail("sshd", "polling")
active = server._Server__jails["sshd"]
database = server.getDatabase()
seed = []
frames = []
try:
    assert not list(active.actions)
    server.startJail("sshd")
    deadline = time.monotonic() + 3
    while not (active.isAlive() and active.actions.is_alive()):
        assert time.monotonic() < deadline
        time.sleep(.01)
    captured_at = time.time()
    for ip, fraction, duration, count in [("127.0.0.82", .6884, 600, 7), ("2001:db8::82", .125, -1, 3)]:
        original = BanTicket(ip, int(captured_at) - 2 + fraction)
        original.setBanTime(duration)
        original.setBanCount(count - 1, always=True)
        original.banned, original.restored = True, True
        assert active.actions.banManager.addBanTicket(original)
        assert original.getBanCount() == count
        database.addBan(active, original)
        seed.append(dict(ip=ip, start=original.getTime(), end=original.getEndOfBanTime(), duration=duration, bancount=count))
    def sql_image():
        with sqlite3.connect("file:" + str(root / "fixture.sqlite") + "?mode=ro", uri=True) as conn:
            assert conn.execute("PRAGMA quick_check").fetchone() == ("ok",)
            return {table: conn.execute("SELECT jail,ip,timeofban,bantime,bancount,hex(CAST(data AS BLOB)) FROM " + table + " ORDER BY jail,ip,timeofban").fetchall() for table in ("bips", "bans")}
    sql_before = sql_image()
    expected = {row["ip"]: row for row in seed}
    for nonce in ("1" * 32, "2" * 32):
        w0, b0 = time.time_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        code, raw = server._Server__transm.proceed(["get", "sshd", "panel-current-tickets", nonce])
        b1, w1 = time.clock_gettime_ns(time.CLOCK_BOOTTIME), time.time_ns()
        assert code == 0, repr(raw)
        response = json.loads(raw)
        assert response["nonce"] == nonce and len(response["rows"]) == 2
        for row in response["rows"]:
            assert {k: row[k] for k in ("ip", "start", "end", "duration", "bancount")} == expected[row["ip"]]
            assert row["banned"] and row["restored"]
        frames.append(dict(raw=raw, window=dict(wall_before=w0, wall_after=w1, boot_before=b0, boot_after=b1)))
    assert json.loads(frames[0]["raw"])["rows"] == json.loads(frames[1]["raw"])["rows"]
    assert sql_image() == sql_before
    for stored in sql_before["bips"]:
        source = expected[stored[1]]
        assert stored[2] == round(source["start"]) and stored[2] != source["start"]
    assert server._Server__transm.proceed(["ping"]) == (0, "pong")
    for command in (["get", "sshd", "panel-current-tickets"], ["get", "sshd", "panel-current-tickets", "bad"], ["get", "sshd", "panel-current-tickets", "3" * 32, "extra"]):
        assert server._Server__transm.proceed(command)[0] == 1
    server.addJail("other", "polling")
    assert server._Server__transm.proceed(["get", "sshd", "panel-current-tickets", "4" * 32])[0] == 1
    server.delJail("other")
finally:
    server.stopAllJail()
    database.close()
assert not list(server._Server__jails)
assert threading.active_count() == 1
print(json.dumps(dict(passed=True, frames=frames, originals=seed, captured_at=captured_at,
                     sql_before=sql_before, source_sha256=dict(_CURRENT_TICKET_SOURCES),
                     synthetic_tickets=True, actual_stock_dispatcher=True, actual_socket_or_ssh=False,
                     kernel_protection=False, sources_or_service_installed=False), sort_keys=True))
