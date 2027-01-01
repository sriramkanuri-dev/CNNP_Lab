"""Live network lab implementation. Run only as root via the experiment runner."""
import contextlib, json, os, pathlib, re, ssl, subprocess as sp, sys, tempfile, time, uuid
from evidence_names import title
n=int(sys.argv[1]); out=pathlib.Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=True)
prefix='cnnp-'+uuid.uuid4().hex[:8]; ns=[]; procs=[]
def run(*args,ok=True):
    p=sp.run(list(map(str,args)),text=True,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=180)
    print('$',*args,flush=True); print(p.stdout,flush=True)
    if ok and p.returncode: raise RuntimeError(f'command failed: {p.returncode}')
    return p
def stage(i,description,fn):
    path=out/(title(n,i)+'_live.log')
    with path.open('w') as f,contextlib.redirect_stdout(f):
        print(description,flush=True); fn(); print('STAGE COMPLETED',flush=True)
    print(path.read_text(),flush=True)
def make(label):
    x=prefix+'-'+label; run('ip','netns','add',x); ns.append(x); ex(x,'ip','link','set','lo','up'); return x
def ex(x,*a,ok=True): return run('ip','netns','exec',x,*a,ok=ok)
def pair(a,b,ia,ib,aa=None,bb=None):
    run('ip','link','add',ia,'netns',a,'type','veth','peer','name',ib,'netns',b)
    for x,i,addr in [(a,ia,aa),(b,ib,bb)]:
        if addr: ex(x,'ip','addr','add',addr,'dev',i)
        ex(x,'ip','link','set',i,'up')
def bg(x,args,path):
    with open(path,'w') as f: p=sp.Popen(['ip','netns','exec',x,*map(str,args)],stdout=f,stderr=sp.STDOUT)
    procs.append(p); return p
def ping(x,addr,*args,ok=True): return ex(x,'ping','-n','-c','1','-W','2',*args,addr,ok=ok)
def fail(p): 
    if p.returncode==0: raise RuntimeError('expected failure did not occur')
def capture(x,iface,path,flt=''):
    args=['tcpdump','--immediate-mode','-U','-i',iface,'-w',path]; args+=flt.split(); p=bg(x,args,str(path)+'.log'); time.sleep(.4)
    if p.poll() is not None: raise RuntimeError('capture startup failed')
    return p
def stop(p):
    if p.poll() is None: p.terminate(); p.wait(10)
def traffic(a,b,addr,port=1234):
    server=bg(b,['python3','-u','-c','import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("",'+str(port)+')); s.listen(); c,_=s.accept(); b=c.recv(4096); c.sendall(b); c.close(); s.close()'],out/'receiver.log')
    time.sleep(.3); ex(a,'python3','-c',f'import socket; s=socket.create_connection(("{addr}",{port}),5); s.sendall(b"Hello from host1!"); assert s.recv(4096)==b"Hello from host1!"; s.close()'); assert server.wait(10)==0
def basic():
    a=make('a'); b=make('b'); pair(a,b,'veth-a','veth-b','10.12.0.1/24','10.12.0.2/24'); return a,b
def browser_lab():
    import base64, hashlib, html, pwd, shutil
    a,b=basic()
    conf=pathlib.Path('/etc/netns')/a
    resolver=conf/'resolv.conf'
    nsswitch=conf/'nsswitch.conf'
    conf.mkdir(parents=True,exist_ok=False)
    server=dns=cap=None
    try:
        resolver.write_text('nameserver 10.12.0.2\noptions timeout:1 attempts:1\n')
        host_nss = pathlib.Path('/etc/nsswitch.conf').read_text()
        host_nss = re.sub(
            r'(?m)^hosts:.*$',
            'hosts: files dns',
            host_nss
        )
        nsswitch.write_text(host_nss)

        ex(a, 'cat', '/etc/resolv.conf')
        ex(a, 'grep', '^hosts:', '/etc/nsswitch.conf')

        cert=temp/'browser.crt'; key=temp/'browser.key'
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=lab.test','-addext','subjectAltName=DNS:lab.test','-keyout',key,'-out',cert)
        pub=sp.check_output(['openssl','x509','-in',str(cert),'-pubkey','-noout'])
        der=sp.check_output(['openssl','pkey','-pubin','-outform','DER'],input=pub)
        pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
        dns=bg(b,['dnsmasq','--no-daemon','--conf-file=/dev/null','--no-resolv','--no-hosts','--listen-address=10.12.0.2','--bind-interfaces','--address=/lab.test/10.12.0.2','--log-queries','--log-facility=-'],out/'dns_server.log')
        server=bg(b,['python3','-u',pathlib.Path(__file__).parent/'browser_peer.py',cert,key],out/'https_server.log')
        cap=capture(a,'veth-a',out/'browser.pcap','port 53 or tcp port 8443')
        time.sleep(1)
        if dns.poll() is not None or server.poll() is not None: raise RuntimeError('DNS/HTTPS peer failed startup')
        uid=int(os.environ['SUDO_UID']); user=pwd.getpwuid(uid)
        # Use a disposable browser profile; execute as the invoking user, with sandbox enabled.
        with tempfile.TemporaryDirectory(prefix='cnnp-browser-') as profile:
            os.chown(profile,uid,user.pw_gid)
            cmd=['runuser','-u',user.pw_name,'--','chromium','--headless','--disable-gpu','--disable-background-networking','--no-first-run','--no-default-browser-check','--no-proxy-server','--disable-features=AsyncDns,DnsOverHttps','--user-data-dir='+profile,'--ignore-certificate-errors-spki-list='+pin,'--dump-dom','--timeout=20000','https://lab.test:8443/']
            result=ex(a,*cmd)
            (out/'browser_output.html').write_text(result.stdout)
        time.sleep(.5); stop(cap); stop(server); stop(dns)
        m=re.search(r'<pre id="evidence">(.+?)</pre>',result.stdout,re.S)
        if not m: raise RuntimeError('Browser evidence not found')
        timing=json.loads(html.unescape(m[1]))
        requests=[line.split() for line in (out/'https_server.log').read_text().splitlines() if line.startswith('REQUEST ') and line.split()[3]=='/']
        assert len(requests)>=2, 'Two HTTPS requests required'
        assert 'query[A] lab.test' in (out/'dns_server.log').read_text(), 'No actual DNS A query observed'
        assert all(timing[k]['bytes']>0 and timing[k]['name']=='https://lab.test:8443/' for k in ('cold','warm')), 'Missing actual transfer'
        assert timing['cold']['secure_start']>0, 'No TLS timing observed'
        timing['server_observed_connection_reuse']=requests[0][2]==requests[1][2]
        (out/'browser_timing.json').write_text(json.dumps(timing,indent=2))
        print(json.dumps(timing,indent=2),flush=True)
        print('Validated two actual browser HTTPS requests and local DNS; certificate is pinned to the temporary lab key.',flush=True)
    finally:
        for p in (cap,server,dns):
            if p: stop(p)
        resolver.unlink(missing_ok=True)
        nsswitch.unlink(missing_ok=True)
        conf.rmdir()

def early_live():
    if 7 <= n <= 11:
        from linux_recon import run_lab
        run_lab(n,globals())
        return
    if n==1:
        a,b=basic(); p=capture(a,'veth-a',out/'sender_capture.pcap','tcp or udp'); traffic(a,b,'10.12.0.2')
        ex(a,'python3','-c','import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"x"*64,("10.12.0.2",1234))') ; time.sleep(.5); stop(p)
        for flt in ('tcp.len > 0','udp.length > 8'):
            q=run('tshark','-r',out/'sender_capture.pcap','-Y',flt,'-T','fields','-e','frame.number','-e','frame.len','-e','ip.hdr_len')
            assert any(line.split() and line.split()[0].isdigit() for line in q.stdout.splitlines()), 'empty payload capture: '+flt
        run('editcap','-F','pcapng',out/'sender_capture.pcap',out/'sender_capture.pcapng')
    elif n==2:
        a=make('h1'); r=make('r'); b=make('h2'); pair(a,r,'veth-h1','veth-r1','10.0.1.1/30','10.0.1.2/30'); pair(r,b,'veth-r2','veth-h2','10.0.2.1/30','10.0.2.2/30')
        ex(r,'sysctl','-w','net.ipv4.ip_forward=1'); ex(a,'ip','route','add','10.0.2.0/30','via','10.0.1.2'); ex(b,'ip','route','add','10.0.1.0/30','via','10.0.2.1')
        caps=[(capture(x,i,out/(i+'.pcap'),'tcp port 1234'),i) for x,i in [(a,'veth-h1'),(r,'veth-r1'),(b,'veth-h2')]]
        traffic(a,b,'10.0.2.2')
        time.sleep(1); vals=[]
        for p,i in caps:
            stop(p); q=run('tshark','-r',out/(i+'.pcap'),'-Y','tcp.dstport==1234 && tcp.len>0','-T','fields','-e','tcp.seq_raw','-e','ip.ttl','-e','frame.time_epoch'); vals.append({v[0]: (int(v[1]),v[2]) for line in q.stdout.splitlines() if len(v:=line.split())==3 and v[0].isdigit() and v[1].isdigit()})
        common=set.intersection(*(set(v) for v in vals)); assert common, 'No matching TCP sequence across all three captures'
        for seq in common:
            print('TCP sequence',seq,'TTL and timestamp',[v[seq] for v in vals])
            assert vals[0][seq][0]==vals[1][seq][0] and vals[0][seq][0]-vals[2][seq][0]==1
    elif n==4:
        a,b=basic(); server=bg(b,['iperf3','-s'],out/'iperf_server.log'); time.sleep(.5)
        for label,delay in [('base','10ms'),('impaired','50ms')]:
            ex(a,'tc','qdisc','replace','dev','veth-a','root','netem','delay',delay,'rate','100mbit')
            cap=capture(a,'veth-a',out/(label+'.pcap'),'icmp or tcp port 5201')
            p=bg(a,['ping','-n','-i','.2','-c','150','10.12.0.2'],out/(label+'_ping.log'))
            ex(a,'iperf3','-c','10.12.0.2','-t','30','-J'); assert p.wait(40)==0; time.sleep(.5); stop(cap)
    elif n==5:
        a=make('local'); cap=capture(a,'lo',out/'backlog.pcap','tcp'); ex(a,'python3','-c',"""import socket,time
for backlog in (1,3):
 s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(backlog); clients=[]
 for i in range(8):
  c=socket.socket(); c.settimeout(.15); t=time.monotonic()
  try: c.connect(s.getsockname()); clients.append(c); print(backlog,i,'connected',time.monotonic()-t)
  except TimeoutError: print(backlog,i,'timeout',time.monotonic()-t); c.close()
 for c in clients: c.close()
 s.close()
"""); time.sleep(.5); stop(cap)
    elif n==8:
        a=make('local'); ex(a,'python3','-c',"""import select,socket
for edge in (False,True):
 a,b=socket.socketpair(); a.setblocking(False); b.sendall(b'0123456789'); e=select.epoll(); e.register(a,select.EPOLLIN | (select.EPOLLET if edge else 0)); assert e.poll(.1); first=a.recv(4); ready=e.poll(.1); print('edge',edge,'first',first,'next readiness',ready); assert bool(ready)!=edge
 rest=b''
 while True:
  try: rest+=a.recv(4)
  except BlockingIOError: break
 assert len(rest)==6; e.close(); a.close(); b.close()
""")
    elif n==6:
        browser_lab()
    elif n==7:
        a=make('localhost')
        ex(a,'python3','-c', '''import concurrent.futures,socket,time,resource,statistics
for count in (8,32,64):
 start=time.monotonic(); lat=[]
 def work(i):
  t=time.monotonic()
  with socket.socketpair()[0] as dummy: pass
  a,b=socket.socketpair()
  with a,b:
   a.sendall(b"x"*1024); data=b.recv(1024); b.sendall(data); assert a.recv(1024)==b"x"*1024
  return (time.monotonic()-t)*1000
 with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool: lat=list(pool.map(work,range(count)))
 print(count,"requests/s",count/(time.monotonic()-start),"p95 ms",sorted(lat)[int(.95*count+.999)-1],"peak RSS KiB",resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
''')
        raise RuntimeError('Supplemental socket workload only: original io_models_lab-1.zip and four-model increasing-concurrency validation absent')
    elif n==11:
        raise RuntimeError('Exp 11.pkt not supplied; Packet Tracer topology and router policy counters cannot be verified on Linux. See manual adaptation.')
    elif n in (9,10):
        if n==10:
            run('gcc','-Wall','-DRTO_TEST','-o',temp/'rto',pathlib.Path(__file__).parent/'25220040072_10/rto.c','-lm'); run(temp/'rto')
        a,b=basic(); p=capture(a,'veth-a',out/'tcp.pcap','tcp'); traffic(a,b,'10.12.0.2'); time.sleep(.5); stop(p)
        run('tshark','-r',out/'tcp.pcap','-T','fields','-e','tcp.flags','-e','tcp.seq','-e','tcp.ack','-e','tcp.len')
        raise RuntimeError('Original Week 09 TUN stack not supplied; kernel capture is supplemental, not equivalent')
    elif n==3: print('Independent queue occupancy integration is performed in the Python model.')
    else: raise RuntimeError('Required original external lab asset or browser exercise absent; see LIMITATIONS.md')
def lab12():
    a=b=None; rtt=mss=None; rates={}; cert=temp/'cert.pem'; key=temp/'key.pem'
    def setup():
        nonlocal a,b
        a,b=basic(); print(ssl.OPENSSL_VERSION)
        capture(a,'veth-a',out/'tls.pcap','tcp port 12345')
    def delay():
        for x,i in [(a,'veth-a'),(b,'veth-b')]:
            ex(x,'ethtool','-K',i,'tso','off','gso','off','gro','off'); ex(x,'tc','qdisc','replace','dev',i,'root','netem','delay','15ms')
        assert 'reno' in ex(a,'sysctl','-n','net.ipv4.tcp_available_congestion_control').stdout
    def rtts():
        nonlocal rtt
        ping(a,'10.12.0.2'); p=ex(a,'ping','-n','-c','12','-i','.1','10.12.0.2'); rtt=float(re.search(r'= [\d.]+/([\d.]+)',p.stdout)[1])/1000
    def identity():
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=cnnp.test','-addext','subjectAltName=DNS:cnnp.test','-keyout',key,'-out',cert); run('openssl','verify','-CAfile',cert,'-verify_hostname','cnnp.test',cert)
    def transfer(size,loss):
        nonlocal mss
        args=['tc','qdisc','replace','dev','veth-a','root','netem','delay','15ms']
        if loss: args+=['loss',str(loss)+'%','seed','42']
        ex(a,*args)
        server=bg(b,['python3',str(pathlib.Path(__file__).parent/'tls_peer.py'),'server',str(cert),str(key),str(size)],out/f'tls_{size}_{loss}.log')
        time.sleep(.5); client=ex(a,'python3',pathlib.Path(__file__).parent/'tls_peer.py','client',cert,key,size); assert server.wait(150)==0
        data=json.loads((out/f'tls_{size}_{loss}.log').read_text()); assert data['bytes']==size; print(data)
        mss=json.loads(client.stdout.strip())['mss']; rates[loss]=data['mbps']; ex(a,'tc','-s','qdisc','show','dev','veth-a')
    def predictions():
        for p in (.001,.005,.01,.02): print(p,1.22*8*mss/(rtt*math.sqrt(p))/1e6)
    import math
    for i,(title,fn) in enumerate([('endpoints',setup),('delay',delay),('RTT',rtts),('certificate',identity),('TLS stream',lambda:transfer(65536,0)),('Mathis',predictions),('baseline',lambda:transfer(6291456,0)),('1% loss',lambda:transfer(6291456,1)),('2% loss',lambda:transfer(6291456,2)),('compare',lambda:(predictions(),print(rates)))],1): stage(i,title,fn)
def lab14():
    a=make('client'); b=make('server'); conf=temp/'dhcpd.conf'; leases=temp/'leases'; clientconf=temp/'dhclient.conf'; hook=temp/'hook'
    def config():
        conf.write_text('authoritative; default-lease-time 600; max-lease-time 1200; subnet 192.168.10.0 netmask 255.255.255.0 { range 192.168.10.100 192.168.10.110; option routers 192.168.10.1; }'); leases.touch(); clientconf.write_text('timeout 7; retry 2;')
        hook.write_text('#!/bin/sh\ncase "$reason" in BOUND|RENEW|REBIND|REBOOT) ip addr replace "$new_ip_address/24" dev "$interface"; ip route replace default via "$new_routers" dev "$interface";; esac\n'); hook.chmod(0o700); print(conf.read_text())
    def request():
        return ex(a,'dhclient','-1','-v','-cf',clientconf,'-lf',temp/'client.leases','-pf',temp/'client.pid','-sf',hook,'veth-client',ok=False)
    def start():
        bg(b,['dhcpd','-4','-f','-d','-cf',conf,'-lf',leases,'-pf',temp/'server.pid','veth-server'],out/'dhcp-server.log'); time.sleep(1); print(ex(b,'ss','-lun').stdout)
    def verify():
        p=ex(a,'ip','-4','addr','show','dev','veth-client'); assert re.search(r'192\.168\.10\.10[0-9]/24|192\.168\.10\.110/24',p.stdout); assert '192.168.10.1' in ex(a,'ip','route').stdout
    steps=[lambda:(run('uname','-r'),run('dhcpd','--version'),run('dhclient','--version',ok=False)),lambda:(pair(a,b,'veth-client','veth-server',None,'192.168.10.1/24'),capture(a,'veth-client',out/'dhcp.pcap','udp port 67 or udp port 68')),config,lambda:ex(b,'dhcpd','-t','-cf',conf),lambda:fail(request()),lambda:(ex(a,'ip','link','show'),ex(b,'ss','-lun')),start,lambda: (request().returncode==0 or (_ for _ in ()).throw(RuntimeError('DHCP retry failed'))),verify,lambda:ex(a,'ping','-c','4','192.168.10.1')]
    for i,fn in enumerate(steps,1): stage(i,'DHCP',fn)
def lab16():
    a=make('lan'); r=make('edge'); b=make('site')
    def setup():
        pair(a,r,'pc','inside','10.16.0.2/24','10.16.0.1/24'); pair(r,b,'main0','main1','10.16.1.1/30','10.16.1.2/30'); pair(r,b,'alt0','alt1','10.16.2.1/30','10.16.2.2/30'); ex(b,'ip','addr','add','192.0.2.16/32','dev','lo'); capture(a,'pc',out/'nat.pcap','icmp'); capture(r,'alt0',out/'vxlan.pcap','udp port 4789')
    def routes():
        ex(r,'sysctl','-w','net.ipv4.ip_forward=1'); ex(a,'ip','route','add','default','via','10.16.0.1'); ex(r,'ip','route','add','192.0.2.16/32','via','10.16.1.2'); fail(ex(b,'ip','route','get','10.16.0.2',ok=False))
    def nat():
        ex(r,'nft','add','table','ip','cnnp'); ex(r,'nft','add','chain','ip','cnnp','post','{ type nat hook postrouting priority srcnat; policy accept; }'); ex(r,'nft','add','rule','ip','cnnp','post','ip','saddr','10.16.0.0/24','ip','daddr','192.0.2.16','counter','masquerade'); ping(a,'192.0.2.16'); ex(r,'nft','list','table','ip','cnnp')
    def switch():
        t=time.monotonic(); ex(r,'ip','link','set','main0','down'); time.sleep(.1); ex(r,'ip','route','replace','192.0.2.16/32','via','10.16.2.2'); ping(a,'192.0.2.16'); ms=(time.monotonic()-t)*1000; print('recovery ms',ms); assert ms<=250
    def vx():
        for x,local,remote,i,addr in [(r,'10.16.2.1','10.16.2.2','alt0','172.16.16.1/30'),(b,'10.16.2.2','10.16.2.1','alt1','172.16.16.2/30')]:
            ex(x,'ip','link','add','vx16','type','vxlan','id','16','local',local,'remote',remote,'dev',i,'dstport','4789'); ex(x,'ip','link','set','vx16','mtu','1450','up'); ex(x,'ip','addr','add',addr,'dev','vx16')
    for i,fn in enumerate([setup,routes,lambda:fail(ping(a,'192.0.2.16',ok=False)),nat,lambda:(ping(r,'10.16.2.2'),print('250 ms budget; 100 ms reaction')),switch,vx,lambda:ping(r,'172.16.16.2','-M','do','-s','1422'),lambda:fail(ping(r,'172.16.16.2','-M','do','-s','1423',ok=False)),lambda:(ping(a,'192.0.2.16'),ping(r,'172.16.16.2','-M','do','-s','1422'))],1): stage(i,'NAT/VXLAN',fn)
if __name__=='__main__':
    if os.geteuid()!=0: raise SystemExit('Root required for isolated namespaces')
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        temp=pathlib.Path(tmp)
        try:
            if n<=11: stage(5,'Pending Linux lab verification',early_live)
            elif n==12: lab12()
            elif n==14: lab14()
            elif n==16: lab16()
        finally:
            for p in procs: stop(p)
            for x in reversed(ns):
                for pid in run('ip','netns','pids',x).stdout.split():
                    try: os.kill(int(pid),15)
                    except ProcessLookupError: pass
                run('ip','netns','del',x)
            if 'SUDO_UID' in os.environ and 'SUDO_GID' in os.environ:
                for f in out.iterdir():
                    if f.is_file() and not f.is_symlink():
                        os.chown(f,int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID']))
                        f.chmod(0o600)
