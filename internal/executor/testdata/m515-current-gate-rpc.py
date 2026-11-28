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



# Only the exact owned M515 test can call this probe. It is not embedded in
# the resident executor and has no production route or arbitrary RPC escape.
def main():
    if os.geteuid()!=0 or len(sys.argv)!=5:raise ValueError('private arguments')
    wanted=int(sys.argv[1]);start=sys.argv[2];phase=sys.argv[3];module=pathlib.Path(sys.argv[4])
    if phase not in ('stage','begin') or module.name!='current_'+module.parent.name+'.py' or module.parent.parent.parent.name!='intrusion-legacy-current':raise ValueError('fixed private module')
    canonical_process_ticks(start)
    path=pathlib.Path('/run/fail2ban/fail2ban.sock');parents={}
    for parent in path.parents:
        a=parent.lstat()
        if not stat.S_ISDIR(a.st_mode) or a.st_uid!=0 or a.st_mode&0o022:raise ValueError('unsafe private socket ancestor')
        parents[str(parent)]=(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)
    a=path.lstat();identity=(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)
    if not stat.S_ISSOCK(a.st_mode) or a.st_uid!=0 or stat.S_IMODE(a.st_mode)not in(0o600,0o660,0o700):raise ValueError('unsafe socket')
    command={'stage':['set','sshd','addaction','panel-current-lease',str(module),'{}'],'begin':['set','sshd','action','panel-current-lease','_panel_begin']}[phase]
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as c:
        c.settimeout(8);c.connect(str(path))
        def peer():
            pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
            if pid!=wanted or uid!=0 or process_start_ticks(wanted)!=start:raise ValueError('original peer changed')
            for name,old in parents.items():
                x=pathlib.Path(name).lstat()
                if(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_gid)!=old:raise ValueError('socket ancestor changed')
            x=path.lstat()
            if(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_gid)!=identity:raise ValueError('socket changed')
        def rpc(args):
            if args not in [['version'],['get','sshd','banip','--with-time'],command]:raise ValueError('fixed private RPC only')
            peer();c.sendall(pickle.dumps(args,protocol=2)+END);raw=bytearray()
            while not raw.endswith(END):
                if len(raw)>MAX_REPLY:raise ValueError('private reply capacity')
                chunk=c.recv(min(4096,MAX_REPLY+len(END)+1-len(raw)))
                if not chunk:raise ValueError('unknown reply; no resend')
                raw.extend(chunk)
            peer();return decode_reply(bytes(raw[:-len(END)]))
        if rpc(['version'])!='1.0.2':raise ValueError('exact new Debian12 ABI')
        before=[] if phase=='begin'else rpc(['get','sshd','banip','--with-time']);result=rpc(command);after=before if phase=='begin'else rpc(['get','sshd','banip','--with-time'])
        if before!=after:raise ValueError('original ban labels changed')
        print(json.dumps({'passed':True,'phase':phase,'result':result,'timing':after},separators=(',',':')))
if __name__=='__main__':main()
