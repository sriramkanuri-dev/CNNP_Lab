"""Reconstructed exercises; independent implementations from supplied guides."""
import asyncio, collections, concurrent.futures, heapq, ipaddress as ip, itertools, math, random, selectors, socket, statistics as st, threading, time, tracemalloc
def check(ok, desc):
    if not ok: raise RuntimeError(desc)
    return 'validated: '+desc
def rank(xs,p): return sorted(xs)[math.ceil(p*len(xs))-1]
def jain(x): return sum(x)**2/(len(x)*sum(v*v for v in x))
def listener(backlog=8):
    s=socket.socket(); s.settimeout(5); s.bind(('127.0.0.1',0)); s.listen(backlog); return s
def drain(s):
    data=b''
    while (b:=s.recv(65536)): data+=b
    return data
def bucket(trace,cap,rate):
    tokens=cap; last=0; rows=[]
    for t,n in trace:
        tokens=min(cap,tokens+(t-last)*rate); before=tokens; ok=tokens>=n
        if ok: tokens-=n
        rows.append((t,n,before,ok,tokens)); last=t
    return rows
def early(n):
    if n==1:
        rows=[(p,t,p+h+34,p+h+20,round(100*p/(p+h+34),2)) for p in (64,512,1460) for t,h in [('TCP',20),('UDP',8)]]
        return [rows,check(rows[0][2]==118 and rows[-1][-1]==97.2,'frame sizes and efficiencies')]
    if n==2:
        results=[]
        with listener() as relay, listener() as rx:
            def receive():
                for _ in range(3):
                    with rx.accept()[0] as s:
                        b=drain(s); t=time.monotonic(); s.sendall(b); results.append((t,b))
            th=threading.Thread(target=receive); th.start()
            def forward():
                for _ in range(3):
                    with relay.accept()[0] as s:
                        b=drain(s); t=time.monotonic(); time.sleep(.02)
                        with socket.create_connection(rx.getsockname(),5) as out:
                            out.sendall(b); out.shutdown(socket.SHUT_WR); ack=drain(out)
                        s.sendall(ack); arrivals.append(t)
            arrivals=[]; starts=[]; fw=threading.Thread(target=forward); fw.start()
            for _ in range(3):
                with socket.create_connection(relay.getsockname(),5) as s:
                    starts.append(time.monotonic()); s.sendall(b'Hello from host1!'); s.shutdown(socket.SHUT_WR); assert drain(s)==b'Hello from host1!'
            fw.join(); th.join()
        rows=[((a-b)*1e3,(r-a)*1e3,(r-b)*1e3) for a,b,(r,_) in zip(arrivals,starts,results)]
        return [rows,check(len(rows)==3 and all(x[1]>=20 for x in rows),'three relayed messages and injected delay')]
    if n==3:
        r=random.Random(22); rows=[]
        for rho in (.5,.8,.95,1,1.2):
            t=0; q=collections.deque(); stays=[]; events=[]; drops=0
            for _ in range(10000):
                t+=r.expovariate(rho)
                while q and q[0]<=t: q.popleft()
                if len(q)==16: drops+=1; continue
                d=max(t,q[-1] if q else t)+1; q.append(d); stays.append(d-t); events.extend([(t,1),(d,-1)])
            end=max(t,max(x for x,_ in events)); last=area=depth=0
            for x,delta in sorted(events): area+=(x-last)*depth; depth+=delta; last=x
            l=area/end; lw=sum(stays)/end; assert abs(l-lw)<1e-8
            rows.append((rho,drops,st.mean(stays),l,lw))
        return [rows,check(rows[-1][1]>0,'integrated occupancy agrees with admitted rate times residence')]
    if n==4:
        rows=[(st.mean(x),*[rank(x,p) for p in (.5,.95,.99)]) for x in ([20]*100,[20]*94+[100]*6)]
        return [rows,100e6*.02/8,500000*8/100e6*1000,check(rows[1]==(24.8,20,100,100),'nearest rank percentiles')]
    if n==5:
        rows=[]
        with listener(3) as ln:
            clients=[socket.create_connection(ln.getsockname(),5) for _ in range(3)]
            for c,b in zip(clients,[b'hello',b'he',b'h']):
                c.sendall(b'POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n'+b[:1]); c.sendall(b[1:]); c.shutdown(socket.SHUT_WR)
            for c in clients:
                with ln.accept()[0] as s:
                    f=s.makefile('rb'); header=[]
                    while (line:=f.readline()) not in (b'\r\n',b''): header.append(line)
                    length=int(next(x.split(b':')[1] for x in header if x.lower().startswith(b'content-length:'))); body=f.read(length); rows.append((length,len(body),len(body)==length)); f.close()
                c.close()
        return [rows,check([x[2] for x in rows]==[True,False,False],'HTTP EOF framing')]
    if n==6:
        import struct
        from http.server import HTTPServer,BaseHTTPRequestHandler
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'OK')
            def log_message(self,*a): pass
        dns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); dns.bind(('127.0.0.1',0)); dns.settimeout(5)
        query=b'\x03lab\x04test\x00'+struct.pack('!HH',1,1)
        def respond():
            for _ in range(2):
                b,a=dns.recvfrom(512); dns.sendto(b[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+b[12:]+b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton('127.0.0.1'),a)
        t=threading.Thread(target=respond); t.start(); h=HTTPServer(('127.0.0.1',0),H); ht=threading.Thread(target=h.serve_forever); ht.start(); expiry=-1; rows=[]
        try:
            import http.client
            for now in (0,10,59,60,90):
                start=time.monotonic(); miss=now>=expiry
                if miss:
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                        s.settimeout(5); s.sendto(struct.pack('!HHHHHH',123,0x100,1,0,0,0)+query,dns.getsockname()); b=s.recv(512); addr=socket.inet_ntoa(b[-4:]); expiry=now+struct.unpack('!I',b[-10:-6])[0]
                c=http.client.HTTPConnection(addr,h.server_port,timeout=5); c.request('GET','/'); assert c.getresponse().read()==b'OK'; c.close(); rows.append((now,miss,expiry-now,(time.monotonic()-start)*1000))
        finally: h.shutdown(); ht.join(); h.server_close(); t.join(); dns.close()
        return [rows,check([x[1] for x in rows]==[1,0,0,1,0],'DNS TTL expiry')]
    if n==7:
        rows=[]
        for mode in ('serial','thread','selector','asyncio'):
            with listener() as ln:
                cs=[socket.create_connection(ln.getsockname(),5) for _ in range(8)]
                for c in cs: c.sendall(b'x'*1024); c.shutdown(socket.SHUT_WR)
                ss=[ln.accept()[0] for c in cs]
                def echo(s):
                    with s: s.sendall(drain(s))
                tracemalloc.start(); start=time.perf_counter()
                if mode=='serial':
                    for s in ss: echo(s)
                elif mode=='thread':
                    with concurrent.futures.ThreadPoolExecutor(8) as e: list(e.map(echo,ss))
                elif mode=='selector':
                    with selectors.DefaultSelector() as sel:
                        for s in ss: sel.register(s,selectors.EVENT_READ)
                        while sel.get_map():
                            for key,_ in sel.select(5): sel.unregister(key.fileobj); echo(key.fileobj)
                else:
                    async def main():
                        async def one(s):
                            with s:
                                s.setblocking(False); loop=asyncio.get_running_loop(); b=b''
                                while (x:=await loop.sock_recv(s,4096)): b+=x
                                await loop.sock_sendall(s,b)
                        await asyncio.gather(*(one(s) for s in ss))
                    asyncio.run(main())
                elapsed=(time.perf_counter()-start)*1000; peak=tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
                for c in cs: assert drain(c)==b'x'*1024; c.close()
                rows.append((mode,elapsed,peak,8192))
        return rows
    if n==8:
        q=0; paused=False; rows=[]
        for t in range(8):
            q=max(0,q+(0 if paused else 6)-2); paused=q>2 if paused else q>=8; rows.append((t,q,paused))
        return [('LT',math.ceil(10/4),0),('ET faulty',1,6),('ET drain',math.ceil(10/4),0),rows,check(rows[-1][1]==8,'hysteresis')]
    if n==9:
        ack=101; buf={}; out=b''; rows=['LISTEN -> SYN_RECEIVED -> ESTABLISHED']
        for seq,data in [(104,b'DEF'),(101,b'ABC'),(104,b'DEF')]:
            buf.update((seq+i,b) for i,b in enumerate(data) if seq+i>=ack)
            while ack in buf: out+=bytes([buf.pop(ack)]); ack+=1
            rows.append((seq,data,ack,out))
        return rows+['FIN -> CLOSE_WAIT -> LAST_ACK -> CLOSED',check(out==b'ABCDEF' and ack==107,'cumulative ACK')]
    if n==10:
        s=100; v=50; rows=[(100,s,v,s+4*v)]
        for r in (120,90,110):
            if r==110: rows.append(('timeout',2*max(200,s+4*v)))
            v=.75*v+.25*abs(s-r); s=.875*s+.125*r; rows.append((r,s,v,max(200,s+4*v)))
        return rows+[('duplicate ACKs',len([101]*3),'fast retransmit 101'),check(abs(rows[-1][-1]-216.1328125)<1e-9,'RTO')]
    if n==11:
        rows=[[2**i for i in range(5)]]
        for b in (0,4,16):
            w=[16.,4.]; loss=0
            for i in range(1,41):
                if sum(w)>20+b: w=[v/2 for v in w]; loss+=1
                else: w=[v+1 for v in w]
                if i in (1,10,20,40): rows.append((b,i,w,jain(w)))
            rows.append(('congestion',b,loss))
        return rows+bucket([(t,1000) for t in (0,.1,.5,1)],1500,1000)
    raise ValueError(n)
def later(n):
    """Return stage results in guide order; assumed inputs are annotated."""
    if n==13:
        parent=ip.ip_network('10.13.0.0/23')
        req=[('Engineering',110),('Lab',55),('Admin',24),('Library',12),('Operations',6),('Link 1',2),('Link 2',2)]
        req.sort(key=lambda x:-x[1]); nets=[]; cur=int(parent.network_address)
        for name,h in req:
            size=2**math.ceil(math.log2(h+2)); net=ip.ip_network((cur,32-int(math.log2(size)))); nets.append((name,h,net)); cur+=size
        ranges=[(name,str(net),str(net.network_address+1),str(net.broadcast_address-1)) for name,h,net in nets]
        lookup=[(a,next((name for name,h,net in nets if ip.ip_address(a) in net),'unallocated')) for a in ['10.13.0.126','10.13.0.130','10.13.0.242','10.13.0.254','10.13.1.7']]
        assert all(not a[2].overlaps(b[2]) for a,b in itertools.combinations(nets,2))
        return [(str(parent),str(parent.netmask),parent.num_addresses,str(parent.broadcast_address)),[(p,2**(32-p)-2) for p in range(24,31)],req,[(a,b,str(c)) for a,b,c in nets],ranges,lookup,('overlap injected',nets[0][2].overlaps(ip.ip_network('10.13.0.64/26'))),('requested/spare/reserved/unused',sum(h for _,h,_ in nets),sum(net.num_addresses-h-2 for _,h,net in nets),14,parent.num_addresses-sum(net.num_addresses for _,_,net in nets)),list(map(str,ip.collapse_addresses(net for _,_,net in nets))),('overbroad coverage',parent.num_addresses-sum(net.num_addresses for _,_,net in nets))]
    if n==15:
        routes=[(ip.ip_network(a),b) for a,b in [('0.0.0.0/0','default'),('10.0.0.0/8','R1'),('10.15.0.0/16','R2'),('10.15.4.0/24','R3'),('10.15.4.128/25','R4')]]
        def lookup(a,r=routes): return [(str(k),v) for k,v in sorted(r,key=lambda x:-x[0].prefixlen) if ip.ip_address(a) in k]
        edges=[('A','B',2),('A','C',5),('B','C',1),('B','D',5),('C','D',1),('C','E',6),('D','E',2)]
        def spf(edges):
            q=[(0,'A',['A'])]; found={}
            while q:
                c,u,path=heapq.heappop(q)
                if u in found: continue
                found[u]=(c,path)
                for a,b,w in edges:
                    v=b if a==u else a if b==u else None
                    if v and v not in found: heapq.heappush(q,(c+w,v,path+[v]))
            return found
        a,b=16,2; loop=[]
        while a!=16 or b!=16:
            a=min(16,b+1); loop.append((a,b))
            if a==b==16: break
            b=min(16,a+1); loop.append((a,b))
        assert spf(edges)['E'][0]==6
        return [list(map(str,routes)),lookup('10.15.4.150'),[(a,lookup(a)[0]) for a in ['10.15.4.127','10.15.4.128','10.15.5.1','10.16.0.1','1.1.1.1']],lookup('10.15.4.150',routes[:-1]),edges,spf(edges),spf([x for x in edges if x[:2]!=('C','D')]),loop[:2],loop,('poisoned reverse',16,16)]
    if n==17:
        def rem(bits):
            x=int(bits,2)
            while x.bit_length()>=4: x^=0b1011<<(x.bit_length()-4)
            return f'{x:03b}'
        data=f'{ord("K"):08b}'; crc=rem(data+'000'); code=data+crc
        def flip(mask):
            b=f'{int(code,2)^int(mask,2):011b}'; return b,rem(b)
        def storm(edges):
            transit=[(None,'A')]; rows=[]; deliveries=collections.Counter()
            for r in range(8):
                nxt=[]
                for prev,u in transit:
                    if prev is not None: deliveries[u]+=1
                    for a,b in edges:
                        v=b if a==u else a if b==u else None
                        if v and v!=prev: nxt.append((u,v))
                rows.append((r+1,len(nxt),dict(deliveries))); transit=nxt
            return rows
        line=['AB','BC','CD']; ring=line+['DA']; mesh=ring+['AC']; tree=['AB','AC','AD']
        results=[storm(e) for e in (line,ring,mesh,tree)]
        assert crc=='100' and all(flip(f'{1<<i:011b}')[1]!='000' for i in range(11))
        return ['Python CRC/storm model', (data,crc,code),flip('0'*11),flip('00010000000'),flip('00001110000'),[flip(f'{1<<i:011b}') for i in range(11)],flip('00001011000'),*results,[(sum(r[1] for r in a),a[-1]) for a in results]]
    if n==18:
        hosts={'PC1':('S1',30),'PC2':('S2',30),'PC3':('S1',40),'PC4':('S2',40)}
        def paths(vlans):
            return [(a,b,hosts[a][1]==hosts[b][1] and hosts[a][1] in vlans) for a,b in [('PC1','PC2'),('PC3','PC4'),('PC1','PC4')]]
        flows=[350,280,170,140,120,100]
        def capacity(k): return sum(min(1000,sum(flows[i] for i in range(j,len(flows),k))) for j in range(k))
        return [hosts,paths({30,40}),('priorities',4096,8192,12288,'root S1'),('root cost',4,4,'S3->S2 discard'),('S3 via S2',8),[(a,b,speed,speed and 'active' in (a,b)) for a,b,speed in [('active','active',True),('active','passive',True),('passive','passive',True),('active','passive',False)]],[(k,capacity(k)) for k in (2,1)],('assumed 125 m',125<=100,125<=550),paths({30}),paths({30,40})]
    if n==19:
        freq=2400; dist=.09; tx=17; gains=4; cable=3; noise=-95
        def loss(d): return 32.44+20*math.log10(freq)+20*math.log10(d)
        snr=tx+gains-cable-loss(dist)-noise; rates=[6.5,13,19.5,26,39,52,58.5,65]; threshold=[4,7,10,13,17,21,24,27]
        def mcs(s): return max((i for i,v in enumerate(threshold) if v<=s),default=-1)
        def data(i,n): return 36+4*math.ceil((8*(n+34)+22)/(4*rates[i]))
        def cycle(i,n,backoff=7.5): return data(i,n)+34+16+28+backoff*9
        r=random.Random(43); samples=[cycle(7,1400,r.randint(0,15)) for _ in range(10000)]
        return [(freq,dist,tx,gains,cable,noise),(loss(dist),loss(2*dist)),(tx+gains-cable-loss(dist),snr),list(zip(rates,threshold)),[(a,mcs(snr-a)) for a in (0,8,16,24,32,40)],[(i,data(i,1400)) for i in (7,4)],cycle(7,1400),[(i,11200/cycle(i,1400)) for i in range(8)],[(n,8*n/cycle(7,n)) for n in (100,500,1400)],(st.mean(samples),cycle(7,1400))]
    if n==20:
        weights=list(zip(itertools.combinations(range(4),2),[5,2,2,4,3,5]))
        def score(a): return sum(w for (i,j),w in weights if a[i]==a[j])
        def best(ch): return min(itertools.product(ch,repeat=4),key=lambda a:(score(a),a))
        rates=[12,36,54]; duration=[9600/r+180 for r in rates]; shares=[d/sum(duration) for d in duration]; equal=[9600/(3*d) for d in duration]; packet=[9600/sum(duration)]*3
        return [weights,score((1,)*4),[(a:=best([1,6,11]),score(a))],[(a:=best([1,6]),score(a))],duration,(shares,packet),(equal,sum(equal)),(jain(shares),jain(packet),jain(equal)),[(b,min(b,sum(equal))) for b in (12,16,24,40)],[v*min(1,12/sum(equal)) for v in equal]]
    if n==21:
        av=[.9995,.9985,.9998]; single=math.prod(av); pair=av[0]*(1-(1-av[1])**2)*av[2]; shared=pair*.999; minutes=365*24*60
        labels=[3,8,5,4]; count=math.prod(labels); r=random.Random(105); trace=[r.randint(50000,200000) if i%20==0 else r.randint(1000,6000) for i in range(10000)]; total=sum(trace)
        def sample(p,seed):
            r=random.Random(seed); return sum(x for x in trace if r.random()<p)/p
        ps=[.01,.05,.1,.25]; errors=[(p,[abs(sample(p,i)/total-1) for i in range(100)]) for p in ps]; stats=[(p,st.mean(es),rank(es,.95)) for p,es in errors]; chosen=next((p for p,m,_ in stats if m<=.1),None)
        return [av,(single,(1-single)*minutes),(pair,(1-pair)*minutes),(shared,(1-shared)*minutes),(labels,count),(count*2000,count*2000*5760),(len(trace),total,sum(trace[::20])/total),[(p,sample(p,0)) for p in ps],stats,(chosen,chosen*len(trace) if chosen else None)]
    if n==22:
        rules=[('udp',53,True),('tcp',8443,True),('*',0,False)]; rec=[('udp',53),('tcp',8443),('tcp',53),('udp',123)]
        def test(rs): return [(r,next((i,ok) for i,(p,d,ok) in enumerate(rs) if p=='*' or (p,d)==r)) for r in rec]
        trace=[(0,900),(.05,700),(.1,800),(.2,400),(.35,800),(.7,900),(.9,700)]
        rows=bucket(trace,1500,3000); mtu=1480-20-8-8-14
        return [rules,test(rules),test([rules[0],rules[2],rules[1]]),test(rules),(1500,3000),rows,[(c,sum(n for t,n,b,ok,a in bucket(trace,c,3000) if ok)) for c in (1000,1500,3000)],(1480,mtu,mtu-40),[(s,s<=mtu) for s in (mtu,mtu+1,1500)],(test(rules),bucket(trace,3000,3000),mtu<=mtu)]
    if n==23:
        r=random.Random(203); base=55; delays=[base+r.randint(0,20)+(r.randint(20,60) if i%12==11 else 0) for i in range(200)]
        buffers=[10,20,30,40,50,60,80,120,160]; rows=[]
        for b in buffers:
            late=sum(x>base+b for x in delays); d=base+b+30; p=100*late/200; id=.024*d+.11*max(0,d-177.3); ie=95*p/(p+25.1); R=93.2-id-ie; mos=1+.035*R+7e-6*R*(R-60)*(100-R); rows.append((b,late,d,id,ie,R,mos))
        def bw(ms): return 64+78*8/ms
        return [(len(delays),base,delays[:12]),[(p,rank(delays,p)-base) for p in (.5,.95,.99)],[(x[0],x[1]) for x in rows],[(x[0],x[2]) for x in rows],[(x[0],x[3:5]) for x in rows],rows,max(rows,key=lambda x:(x[-1],-x[0])),(64,80,bw(20)),[(m,bw(m)) for m in (10,20,40)],bw(20)*16*1.2]
    if n==24:
        workload=sorted([(t,'bulk',2) for t in range(0,40,10) for _ in range(7)]+[(t+i,'voice',1) for t in range(0,40,10) for i in (1,4,7)])
        def schedule(policy):
            todo=list(workload); ready=[]; t=0; last='voice'; waits={'bulk':[],'voice':[]}
            while todo or ready:
                if not ready and todo: t=max(t,todo[0][0])
                while todo and todo[0][0]<=t: ready.append(todo.pop(0))
                if policy=='fifo': i=0
                else:
                    want='voice' if policy=='priority' or last=='bulk' else 'bulk'; i=next((i for i,x in enumerate(ready) if x[1]==want),0)
                a,k,d=ready.pop(i); waits[k].append(t-a); t+=d; last=k
            return st.mean(waits['bulk']),rank(waits['voice'],.95)
        result=[schedule(x) for x in ('fifo','priority','rr')]
        members={'B':['B1','B2'],'C':['C1'],'D':[]}
        def count(m): return 1+sum(bool(v) for v in m.values())+sum(map(len,m.values()))
        def ptp(f,r,offset=-9):
            t1=1000;t2=t1+f+offset;t3=2000;t4=t3-offset+r; est=((t2-t1)-(t4-t3))/2;return (t1,t2,t3,t4,est,offset-est)
        return [workload,result[0],result[1],result[2],members,(9,count(members)),(changed:={'B':['B1','B2'],'C':[],'D':['D1']},count(changed)),ptp(40,40),ptp(60,40),(result[1][1]<=3,abs(ptp(60,40)[-1])<=5,count(changed)==6)]
    raise ValueError(n)
