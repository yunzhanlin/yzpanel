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



# Fixed internal production RPC. No arbitrary commands, options, socket paths,
# addresses, tickets, ban queries, service operations or implicit retries.
import ast,hashlib,time


def private_read(path,maximum):
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_gid!=0 or before.st_nlink!=1 or stat.S_IMODE(before.st_mode)!=0o600 or not 1<=before.st_size<=maximum:
        raise ValueError('unsafe original current record')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb')as f:
        opened=os.fstat(f.fileno());raw=f.read(maximum+1);after=os.fstat(f.fileno())
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns)
    if len(raw)!=before.st_size or any(identity(s)!=identity(before)for s in(opened,after,path.lstat())):
        raise ValueError('current original record changed')
    return raw


def main():
    if os.geteuid()!=0 or len(sys.argv)!=5:
        raise ValueError('fixed current RPC principal')
    wanted=int(sys.argv[1]);start=sys.argv[2];phase=sys.argv[3];module=pathlib.Path(sys.argv[4])
    canonical_process_ticks(start)
    if phase not in('stage','begin') or re.fullmatch('[a-f0-9]{32}',module.parent.name)is None or module.name!='current_'+module.parent.name+'.py' or module.parent.parent.parent.name!='intrusion-legacy-current' or not module.is_absolute() or str(module)!=os.path.normpath(module):
        raise ValueError('fixed current source scope')
    ancestors={}
    for p in module.parents:
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise ValueError('unsafe current source ancestor')
        ancestors[str(p)]=(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)
    spec=json.loads(private_read(module.parent/'lease-spec.json',64<<10))
    if spec['format']!=2 or spec['control']!=module.parent.name or spec['manager']['pid']!=str(wanted) or spec['manager']['start']!=start or spec['version']not in('1.0.2','1.1.0') or pathlib.Path(spec['security_dir'])!=module.parents[3] or module.parent.parent.name!=spec['id']+'-'+spec['attempt'] or time.clock_gettime_ns(time.CLOCK_BOOTTIME)<spec['issued_boottime_ns'] or spec['deadline_boottime_ns']-time.clock_gettime_ns(time.CLOCK_BOOTTIME)<8_000_000_000:
        raise ValueError('current fixed original lifetime')
    record=pathlib.Path(spec['security_dir'])/'intrusion-legacy-rejoin'/(spec['id']+'-'+spec['attempt'])/spec['control']
    for p in(record,*record.parents):
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('unsafe original control ancestor')
    raw=private_read(record/'current.intent.json',2<<20);intent=json.loads(raw)
    if intent['format']!=2 or intent['spec']!=spec or intent['module_path']!=str(module) or intent['guard_sha256']!=spec['guard_sha256'] or hashlib.sha256(private_read(pathlib.Path(spec['security_dir'])/'intrusion.pending.json',2<<20)).hexdigest()!=spec['guard_sha256']:
        raise ValueError('current original intention changed')
    pending=json.loads(private_read(record/('current-'+phase+'.intent.json'),8192))
    if pending['format']!=1 or pending['phase']!=phase or pending['control']!=spec['control'] or pending['intent_sha256']!=hashlib.sha256(raw).hexdigest() or os.path.lexists(record/('current-'+phase+'.result.json')):
        raise ValueError('not a fresh current RPC attempt')
    source=private_read(module,256<<10);binding=json.loads(private_read(module.parent/'binding.json',8192))
    parsed=ast.parse(source)
    if len(parsed.body)<3 or not isinstance(parsed.body[1],ast.Assign) or len(parsed.body[1].targets)!=1 or not isinstance(parsed.body[1].targets[0],ast.Name) or parsed.body[1].targets[0].id!='_LEASE_SPEC_RAW':raise ValueError('fixed current source literal')
    literal=ast.literal_eval(parsed.body[1].value)
    if not isinstance(literal,str) or json.loads(literal)!=spec:raise ValueError('current source spec changed')
    module_sha=hashlib.sha256(source).hexdigest();spec_sha=hashlib.sha256(literal.encode()).hexdigest()
    expected_binding={'format':1,'id':spec['id'],'attempt':spec['attempt'],'control':spec['control'],'guard_sha256':spec['guard_sha256'],'spec_sha256':spec_sha,'module_sha256':module_sha}
    if binding!=expected_binding or intent['module_sha256']!=module_sha or intent['binding_sha256']!=hashlib.sha256(private_read(module.parent/'binding.json',8192)).hexdigest():raise ValueError('current source binding changed')
    identity={'format':2,'id':spec['id'],'attempt':spec['attempt'],'control':spec['control'],'guard_sha256':spec['guard_sha256'],'spec_sha256':spec_sha,'module_sha256':module_sha,'pid':str(wanted),'start':start,'worker_pid':spec['worker_pid'],'worker_start':spec['worker_start'],'netns':spec['netns'],'deadline_boottime_ns':spec['deadline_boottime_ns']}
    path=pathlib.Path('/run/fail2ban/fail2ban.sock');parents={}
    for parent in path.parents:
        a=parent.lstat()
        if not stat.S_ISDIR(a.st_mode)or a.st_uid!=0 or a.st_mode&0o022:raise ValueError('unsafe socket ancestor')
        parents[str(parent)]=(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)
    a=path.lstat();socket_identity=(a.st_dev,a.st_ino,a.st_mode,a.st_uid,a.st_gid)
    if not stat.S_ISSOCK(a.st_mode)or a.st_uid!=0 or stat.S_IMODE(a.st_mode)not in(0o600,0o660,0o700):raise ValueError('unsafe fixed socket')
    command={'stage':['set','sshd','addaction','panel-current-lease',str(module),'{}'],'begin':['set','sshd','action','panel-current-lease','_panel_begin']}[phase]
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as c:
        c.settimeout(4);c.connect(str(path))
        def peer():
            pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if pid!=wanted or uid!=0 or gid!=0 or process_start_ticks(wanted)!=start:raise ValueError('fixed daemon changed')
            for name,previous in {**parents,**ancestors}.items():
                st=pathlib.Path(name).lstat()
                if(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)!=previous:raise ValueError('current source/socket ancestor changed')
            st=path.lstat()
            if(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)!=socket_identity:raise ValueError('named socket changed')
        def rpc(args):
            if args not in[['version'],['get','sshd','actions'],['get','sshd','action','panel-current-lease','_panel_identity'],command]:raise ValueError('nonfixed RPC')
            peer();c.sendall(pickle.dumps(args,protocol=2)+END);raw=bytearray()
            while not raw.endswith(END):
                left=MAX_REPLY+len(END)+1-len(raw)
                if left<=0:raise ValueError('reply capacity')
                part=c.recv(min(4096,left))
                if not part:raise ValueError('unknown reply; no resend')
                raw.extend(part)
            peer();return decode_reply(bytes(raw[:-len(END)]))
        if rpc(['version'])!=spec['version']:raise ValueError('fixed daemon version changed')
        if rpc(['get','sshd','actions'])!=(['iptables-multiport']if phase=='stage'else['iptables-multiport','panel-current-lease']):raise ValueError('current complete action scope changed')
        if phase=='begin'and rpc(['get','sshd','action','panel-current-lease','_panel_identity'])!=identity:raise ValueError('current coordinator identity changed')
        result=rpc(command) # Exactly one SET, no exception or timeout retries.
        if result!=('panel-current-lease'if phase=='stage'else'started')or rpc(['get','sshd','actions'])!=['iptables-multiport','panel-current-lease']or rpc(['get','sshd','action','panel-current-lease','_panel_identity'])!=identity:raise ValueError('current reply or actual published identity changed')
        print(json.dumps({'format':2,'passed':True,'phase':phase,'result':result,'identity':identity},separators=(',',':')))

if __name__=='__main__':
    try:main()
    except BaseException:
        print('{"format":0}')
        sys.exit(1)
