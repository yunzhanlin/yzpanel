import io,json,os,pathlib,pickle,pickletools,re,socket,stat,struct,sys,traceback
END = b"<F2B_END_COMMAND>"
MAX_REPLY = 65536
OPS = frozenset("PROTO FRAME STOP MARK NONE NEWTRUE NEWFALSE INT BININT BININT1 BININT2 LONG LONG1 LONG4 FLOAT BINFLOAT UNICODE BINUNICODE SHORT_BINUNICODE BINUNICODE8 STRING BINSTRING SHORT_BINSTRING EMPTY_LIST LIST APPEND APPENDS EMPTY_TUPLE TUPLE TUPLE1 TUPLE2 TUPLE3 EMPTY_DICT DICT SETITEM SETITEMS PUT BINPUT LONG_BINPUT GET BINGET LONG_BINGET MEMOIZE".split())


class Primitives(pickle.Unpickler):
    def find_class(self, module, name):
        raise ValueError("nonprimitive reply")

    def persistent_load(self, pid):
        raise ValueError("persistent reply")


def decode_reply(raw):
    if not 1 <= len(raw) <= MAX_REPLY:
        raise ValueError("reply capacity")
    count, stopped = 0, False
    for op, argument, position in pickletools.genops(raw):
        count += 1
        if count > 8192 or op.name not in OPS or op.name == "FRAME" and not 0 <= argument <= len(raw):
            raise ValueError("reply grammar")
        if op.name in ("PUT", "GET", "BINPUT", "LONG_BINPUT", "BINGET", "LONG_BINGET") and not 0 <= int(argument) <= 8192:
            raise ValueError("reply memo capacity")
        if op.name == "STOP":
            stopped = position + 1 == len(raw)
    if not stopped:
        raise ValueError("reply trailing data")
    value = Primitives(io.BytesIO(raw)).load()
    seen, used = set(), 0

    def inspect(item, depth):
        nonlocal used
        used += 1
        if depth > 12 or used > 8192:
            raise ValueError("reply tree capacity")
        kind = type(item)
        if kind in (str, int, bool, float, type(None)):
            if kind is str and (len(item.encode("utf-8")) > 24576 or "\x00" in item):
                raise ValueError("reply string capacity")
            return
        if kind not in (list, tuple, dict) or id(item) in seen or len(item) > 1024:
            raise ValueError("nonprimitive, aliased or oversized container")
        seen.add(id(item))
        for child in item:
            inspect(child, depth + 1)
            if kind is dict:
                inspect(item[child], depth + 1)

    inspect(value, 0)
    if type(value) not in (tuple, list) or len(value) != 2 or type(value[0]) is not int or value[0] != 0:
        raise ValueError("unsuccessful reply")
    return value[1]



# Private protocol experiment only. Never imported by the resident executor.
# IPs are NOT restored to the BanManager: the only transfer uses the current
# authenticated live ticket and the target action's reban method.
def main():
    if os.geteuid()!=0 or len(sys.argv)!=5:
        raise ValueError('private probe arguments')
    wanted=int(sys.argv[1]);start=sys.argv[2];phase=sys.argv[3];values=json.loads(sys.argv[4])
    if not 2<=wanted<=1<<22 or phase not in ('stage','transfer','retire') or not isinstance(values,dict) or not 20<=len(values)<=40 or any(type(k)is not str or type(v)is not str or len(v)>8192 for k,v in values.items()):
        raise ValueError('private probe scope')
    if values.get('actname')!='nftables' or values.get('name')!='sshd' or values.get('table')!='f2b-table' or values.get('port')!='2882' or values.get('nftables')!='nft' or values.get('actionreban') or values.get('actionrepair') or values.get('actionreload'):
        raise ValueError('private fixed target')
    canonical_process_ticks(start)
    path=pathlib.Path('/run/fail2ban/fail2ban.sock');parents={}
    for parent in path.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:raise ValueError('private socket parent')
        parents[str(parent)]=(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid)
    s=path.lstat();identity=(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid)
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)not in(0o600,0o660,0o700):raise ValueError('private socket identity')
    commands=[]
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
        c.settimeout(4);c.connect(str(path))
        def peer():
            pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
            if pid!=wanted or uid!=0 or process_start_ticks(wanted)!=start:raise ValueError('private original service lifetime')
            for n,w in parents.items():
                a=pathlib.Path(n).lstat()
                if(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)!=w:raise ValueError('private socket ancestor changed')
            a=path.lstat()
            if(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)!=identity:raise ValueError('private socket changed')
        rows=[[k,values[k]]for k in sorted(values)]
        setter={'stage':[['set','sshd','addaction','nftables'],['multi-set','sshd','action','nftables',rows]],'transfer':[['set','sshd','action','nftables','reban',json.dumps({'aInfo':{'ip':ip,'family':family}},sort_keys=True,separators=(',',':'))] for ip,family in [('127.0.0.3','inet4'),('2001:db8::3','inet6')]],'retire':[['set','sshd','action','iptables-multiport','stop'],['set','sshd','delaction','iptables-multiport']]}[phase]
        def rpc(command):
            if command not in [['version'],['get','sshd','actions'],['get','sshd','banip','--with-time']]+setter:raise ValueError('private fixed protocol only')
            peer();commands.append(command);c.sendall(pickle.dumps(command,protocol=2)+END);raw=bytearray()
            while not raw.endswith(END):
                remaining=MAX_REPLY+len(END)+1-len(raw)
                if remaining<=0:raise ValueError('private response capacity')
                chunk=c.recv(min(4096,remaining))
                if not chunk:raise ValueError('private incomplete response')
                raw.extend(chunk)
            peer();return decode_reply(bytes(raw[:-len(END)]))
        if rpc(['version'])!='1.0.2':raise ValueError('private exact Debian12 protocol')
        actions=rpc(['get','sshd','actions']);expected=['iptables-multiport']if phase=='stage' else ['iptables-multiport','nftables']
        if sorted(actions)!=expected:raise ValueError('private action set changed')
        before=rpc(['get','sshd','banip','--with-time'])
        if type(before)is not list or len(before)!=2 or any(type(row)is not str for row in before) or sorted(row.split(' \t',1)[0] for row in before)!=['127.0.0.3','2001:db8::3']:raise ValueError('private live original SSH ticket missing')
        for command in setter:rpc(command)
        after=rpc(['get','sshd','banip','--with-time'])
        if before!=after:raise ValueError('private live ticket timing changed')
        current=rpc(['get','sshd','actions']);wanted_actions=['nftables']if phase=='retire'else['iptables-multiport','nftables']
        if sorted(current)!=wanted_actions:raise ValueError('private action phase not achieved')
        print(json.dumps({'passed':True,'phase':phase,'same_live_ticket':True,'with_time':before,'commands':commands},separators=(',',':')))
if __name__=='__main__':
    try:main()
    except BaseException:
        traceback.print_exc(file=sys.stderr);raise
