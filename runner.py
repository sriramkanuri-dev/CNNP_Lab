"""Sequential fail-closed runner; evidence stays directly inside each experiment."""
import argparse,csv,hashlib,json,os,pathlib,subprocess as sp,sys,time,shutil,fcntl
from gui_evidence import evidence
from evidence_names import title
root=pathlib.Path(__file__).resolve().parent
p=argparse.ArgumentParser()
p.add_argument('--retries',type=int,default=1)
p.add_argument('--fresh',action='store_true',help='Clear only generated evidence, all checkpoints and reports.')
args=p.parse_args()
if not 0<=args.retries<=5: p.error('retries must be 0..5')
if os.geteuid()==0: sys.exit('Run as normal Niri desktop user; only network subprocesses use sudo.')
state=root/'reports'; state.mkdir(exist_ok=True)
lock=(state/'lock').open('w')
try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError: sys.exit('Another run is active')
checkpoint=state/'checkpoints.json'
def folders(d):
    if d.is_symlink() or not d.is_dir(): raise RuntimeError('Invalid experiment folder '+str(d))
    for name in ('screenshots','logs','captures'):
        path=d/name
        if path.is_symlink(): raise RuntimeError('Refusing evidence symlink '+str(path))
        yield path
def clear(d):
    for path in folders(d):
        if path.exists(): shutil.rmtree(path)
        path.mkdir()
        (path/'.gitkeep').touch()
    # Legacy result file written by the 01–11 Python wrappers, never source.
    (d/(d.name+'_result.txt')).unlink(missing_ok=True)
if args.fresh:
    for i in range(1,25): clear(root/f'25220040072_{i:02}')
    checkpoint.unlink(missing_ok=True)
done=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def atomic(path,data):
    tmp=path.with_suffix('.tmp');tmp.write_text(data);tmp.replace(path)
def fingerprint(d):
    paths=[root/x for x in ('models.py','live.py','tls_peer.py','capture.sh','runner.py','gui_evidence.py','browser_peer.py','evidence_names.py')]
    if 7<=int(d.name[-2:])<=11:
        paths += [root/x for x in ('linux_recon.py','io_reconstruction.py','tun_reconstruction.py')]
    paths+=list(d.glob('*.py'))+list(d.glob('*.c'))+list(d.glob('*.pdf'))+list(d.glob('*_guide.txt'))
    return {str(x.relative_to(root)):digest(x) for x in paths}
def valid(rec,d):
    try:
        return rec['source']==fingerprint(d) and bool(rec['evidence']) and all(digest(root/k)==v for k,v in rec['evidence'].items())
    except (KeyError,OSError): return False
status={i:('NOT_RUN','Waiting for preceding experiment') for i in range(1,25)}
def report():
    with (state/'PASS_FAIL.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['experiment','status','detail']);w.writerows((f'25220040072_{i:02}',*status[i]) for i in range(1,25))
    print('\n'.join(f'{i:02} {s[0]} {s[1]}' for i,s in status.items()),flush=True)
def logged(cmd,path,timeout=600):
    with path.open('w') as f:
        f.write('Command: '+repr(cmd)+'\n');f.flush()
        cp=sp.run(cmd,stdout=f,stderr=sp.STDOUT,text=True,timeout=timeout)
    print(path.read_text(),flush=True)
    if cp.returncode: raise RuntimeError(f'exit {cp.returncode}: {path.name}')
def shot(image,log):
    print('Capturing current Niri desktop in 2 seconds.',flush=True);time.sleep(2)
    logged(['bash',str(root/'capture.sh'),str(image)],log,30)
    if not image.is_file() or image.stat().st_size<100: raise RuntimeError('missing screenshot')
FILTERS={
 1:[('sender_capture.pcapng','tcp.len > 0','tcp_headers'),('sender_capture.pcapng','udp.length > 8','udp_headers')],
 2:[(f'{x}.pcap','tcp.dstport == 1234 && tcp.len > 0',name) for x,name in [('veth-h1','sender_tcp'),('veth-r1','router_tcp'),('veth-h2','receiver_tcp')]],
 4:[('base.pcap','icmp or tcp.port == 5201','baseline_traffic'),('impaired.pcap','icmp or tcp.port == 5201','impaired_traffic')],
 5:[('backlog.pcap','tcp','tcp_backlog')],
 6:[('browser.pcap','dns','dns_query_response'),('browser.pcap','tls','https_tls')],
  9:[('tcp.pcap','tcp.flags.syn == 1 or tcp.flags.fin == 1','tcp_handshake_close'),('tcp.pcap','tcp.len > 0','tcp_sequence_reassembly')],
  10:[('tcp.pcap','tcp.port == 40010','timeout_recovery'),('tcp.pcap','tcp.port == 40011','duplicate_ack_recovery')],
  11:[('policy.pcap','http','routed_http'),('policy.pcap','icmp','routed_ping')],
 12:[('tls.pcap','tls','tls_session')],
 14:[('dhcp.pcap','dhcp','dhcp_exchange')],
 16:[('nat.pcap','icmp','nat_icmp'),('vxlan.pcap','vxlan','vxlan_encapsulation')],
}
def organize(d):
    # Existing live helper writes all evidence to logs; only packet captures move.
    for x in (d/'logs').iterdir():
        if x.is_file() and x.suffix.lower() in {'.pcap','.pcapng'}:
            x.replace(d/'captures'/x.name)
def gui(i,d):
    for trace,flt,label in FILTERS.get(i,[]):
        evidence(root,d/'captures'/trace,flt,d/'screenshots'/(label+'_wireshark.png'),d/'logs'/(label+'_wireshark.log'))
def one(i,d):
    logs=d/'logs';screens=d/'screenshots';script=d/(d.name+'.py')
    def screenshot(label):
        shot(screens/(label+'.png'),logs/(label+'_capture.log'))
    def step(j,cmd):
        label=title(i,j);logged(cmd,logs/(label+'.log'));screenshot(label)
    def live(label,timeout):
        try:
            logged(['sudo','--',sys.executable,str(root/'live.py'),str(i),str(logs)],logs/(label+'.log'),timeout)
        except Exception:
            organize(d)
            if FILTERS.get(i) and all((d/'captures'/name).exists() for name,_,_ in FILTERS[i]):
                try:gui(i,d)
                except Exception as exc:(logs/'supplemental_gui_error.txt').write_text(str(exc)+'\n')
            raise
        organize(d)
    if i<=11:
        label=title(i,3)
        logged([sys.executable,str(script),str(i)],logs/(label+'.log'))
        result=d/(d.name+'_result.txt')
        if result.exists(): result.replace(logs/'python_result.txt')
        screenshot(label)
        if i==3:
            (logs/'queue_occupancy_live.log').write_text('Independent occupancy integration validated by Python assertions.\n')
        else: live('network_exercise',900)
        screenshot(title(i,5))
        gui(i,d)
    elif i in (12,14,16):
        live('network_exercise',1800)
        for j in range(1,11):
            label=title(i,j);log=logs/(label+'_live.log')
            if not log.exists() or 'STAGE COMPLETED' not in log.read_text(): raise RuntimeError('incomplete operation: '+label)
            print(log.read_text(),flush=True);screenshot(label)
        gui(i,d)
    else:
        for j in range(1,13 if i==17 else 11): step(j,[sys.executable,str(script),str(j)])
for i in range(1,25):
    name=f'25220040072_{i:02}';d=root/name
    if name in done and valid(done[name],d):
        status[i]=('PASS','checkpoint and evidence verified');continue
    # Invalidating earlier evidence invalidates later checkpoints; later screenshots are kept
    # only until their own rerun unless --fresh was requested.
    for k in list(done):
        if int(k[-2:])>=i:done.pop(k)
    atomic(checkpoint,json.dumps(done,indent=2))
    for retry in range(args.retries+1):
        clear(d)
        print(f'{name}: execution {retry+1}/{args.retries+1}, same experiment folder',flush=True)
        try:
            one(i,d)
            files={str(x.relative_to(root)):digest(x) for directory in folders(d) for x in directory.rglob('*') if x.is_file() and x.name!='.gitkeep'}
            done[name]={'source':fingerprint(d),'evidence':files};atomic(checkpoint,json.dumps(done,indent=2));status[i]=('PASS',name);break
        except Exception as exc:
            (d/'logs'/'FAIL.txt').write_text(str(exc)+'\n')
            status[i]=('FAIL',str(exc));print('FAIL',name,exc,flush=True)
    report()
    if status[i][0]!='PASS':sys.exit(1)
report()
