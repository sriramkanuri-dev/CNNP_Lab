"""Privileged isolated lab dispatcher; uses live.py's namespace and cleanup helpers."""
import sys,time,pathlib,re,subprocess
ROOT=pathlib.Path(__file__).resolve().parent
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def run_lab(n,lab):
    # 'lab' is the live runner namespace (existing helper functions and temp paths).
    make,ex,bg,capture,stop,pair,run,out,temp=(lab[k] for k in ('make','ex','bg','capture','stop','pair','run','out','temp'))
    print('Reconstructed Linux alternative to missing guide companion files.')
    if n in (7,8):
        a=make('io')
        ex(a,'python3',ROOT/'io_reconstruction.py',n)
    elif n in (9,10):
        if n==10:
            run('gcc','-Wall','-DRTO_TEST','-o',temp/'rto',ROOT/'25220040072_10/rto.c','-lm');run(temp/'rto')
        a=make('tun')
        ex(a,'ip','tuntap','add','dev','tun0','mode','tun')
        ex(a,'ip','addr','add','10.9.0.1/24','dev','tun0')
        ex(a,'ip','link','set','tun0','up')
        receiver=bg(a,['python3','-u',ROOT/'tun_reconstruction.py','receiver',1 if n==9 else 2],out/'tcp_receiver.log')
        time.sleep(.5)
        require(receiver.poll() is None,'TCP receiver startup failed')
        cap=capture(a,'tun0',out/'tcp.pcap','tcp port 1234')
        ex(a,'python3',ROOT/'tun_reconstruction.py',n)
        require(receiver.wait(15)==0,'TCP receiver error')
        time.sleep(.4);stop(cap)
        delivered=re.findall(r'^DELIVERED (\w+)$',(out/'tcp_receiver.log').read_text(),re.M)
        expected=['414243444546'] if n==9 else ['54494d4552','41424344']
        require(delivered==expected,'application bytes mismatch '+str(delivered))
        q=run('tshark','-r',out/'tcp.pcap','-Y','tcp','-T','fields','-e','tcp.seq_raw','-e','tcp.ack_raw','-e','tcp.flags','-e','tcp.len')
        require(any(line.split() and line.split()[0].isdigit() for line in q.stdout.splitlines()),'empty TCP trace')
        print('Reconstructed TUN user peer + Linux kernel receiver verified actual application delivery',delivered)
    elif n==11:
        c1=make('pc0');c2=make('pc1');r=make('router');s=make('server')
        pair(c1,r,'pc0','rp0','192.168.1.2/24',None)
        pair(c2,r,'pc1','rp1','192.168.1.3/24',None)
        pair(r,s,'srv0','server0','192.168.2.1/24','192.168.2.10/24')
        ex(r,'ip','link','add','br0','type','bridge')
        for i in ('rp0','rp1'):ex(r,'ip','link','set',i,'master','br0')
        ex(r,'ip','addr','add','192.168.1.1/24','dev','br0');ex(r,'ip','link','set','br0','up')
        ex(r,'sysctl','-w','net.ipv4.ip_forward=1')
        for c in (c1,c2):ex(c,'ip','route','add','192.168.2.0/24','via','192.168.1.1')
        ex(s,'ip','route','add','192.168.1.0/24','via','192.168.2.1')
        (temp/'index.html').write_text('<h1>CNNP 11 HTTP verification</h1>')
        http=bg(s,['python3','-u','-m','http.server','80','--bind','192.168.2.10','--directory',temp],out/'http_server.log')
        time.sleep(.5);require(http.poll() is None,'HTTP server unavailable')
        cap=capture(r,'srv0',out/'policy.pcap','icmp or tcp port 80')
        fetch=['python3','-c','import urllib.request; o=urllib.request.build_opener(urllib.request.ProxyHandler({})); b=o.open("http://192.168.2.10/",timeout=20).read(); assert b"CNNP 11 HTTP verification" in b; print("HTTP verified",len(b))']
        ex(c1,*fetch);ex(c2,*fetch);ex(c1,'ping','-n','-c','2','-W','2','192.168.2.10')
        ex(r,'tc','qdisc','add','dev','srv0','clsact')
        ex(r,'tc','filter','add','dev','srv0','egress','protocol','ip','pref','10','matchall','action','police','rate','8kbit','burst','1500','mtu','1500','conform-exceed','drop')
        # HTTP and ping overlap; a bounded ping burst deliberately exceeds the policy.
        transfer=bg(c1,fetch,out/'policy_http.log')
        probe=ex(c2,'ping','-n','-c','24','-i','.05','-s','1000','-W','2','192.168.2.10',ok=False)
        require(transfer.wait(30)==0,'HTTP under policy did not complete')
        q=ex(r,'tc','-s','filter','show','dev','srv0','egress')
        require(re.search(r'(?:dropped|overlimits)\s+[1-9]\d*',q.stdout),'no policer drops/overlimits measured')
        time.sleep(.5);stop(cap);stop(http)
        for flt in ('http','icmp'):
            z=run('tshark','-r',out/'policy.pcap','-Y',flt,'-T','fields','-e','frame.number')
            require(any(line.strip().isdigit() for line in z.stdout.splitlines()),'missing '+flt+' packets')
        print('Linux router policy counters and both packet types verified. Linux tc is a substitute for Cisco show policy-map, not a .pkt recreation.')
    else:raise ValueError(n)
