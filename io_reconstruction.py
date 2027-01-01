"""Linux loopback workload for experiments 07 and 08; no external traffic."""
import asyncio, concurrent.futures, multiprocessing as mp, os, resource, select, selectors, socket, statistics, subprocess, sys, time
PAYLOAD=b'x'*1024
def require(value,message):
    if not value: raise RuntimeError(message)
def drain(s):
    result=bytearray()
    while (b:=s.recv(65536)):result.extend(b)
    return bytes(result)
def client_worker(address,n,pipe):
    sockets=[];latencies=[]
    try:
        with selectors.DefaultSelector() as sel:
            for i in range(n):
                s=socket.create_connection(address,5);s.settimeout(5)
                start=time.perf_counter();s.sendall(PAYLOAD);s.shutdown(socket.SHUT_WR)
                s.setblocking(False);sockets.append(s);sel.register(s,selectors.EVENT_READ,(start,bytearray()))
            pipe.send(('ready',n))
            end=time.monotonic()+15
            while sel.get_map():
                if time.monotonic()>end:raise RuntimeError('client receive timeout')
                for key,_ in sel.select(.2):
                    s=key.fileobj;start,buf=key.data
                    try:b=s.recv(65536)
                    except BlockingIOError:continue
                    if b:buf.extend(b)
                    else:
                        require(buf==PAYLOAD,'echo mismatch')
                        latencies.append((time.perf_counter()-start)*1000)
                        sel.unregister(s);s.close()
            pipe.send(('result',latencies))
    except Exception as exc:pipe.send(('error',str(exc)))
    finally:
        for s in sockets:s.close()
        pipe.close()
def bench(mode,n):
    with socket.socket() as ln:
        ln.settimeout(5);ln.bind(('127.0.0.1',0));ln.listen(n+4)
        baseline=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ctx=mp.get_context('fork');parent,child=ctx.Pipe()
        c=ctx.Process(target=client_worker,args=(ln.getsockname(),n,child));c.start();child.close()
        accepted=[]
        try:
            require(parent.poll(10),'clients not ready');msg=parent.recv();require(msg==('ready',n),str(msg))
            for _ in range(n):
                s,_=ln.accept();s.settimeout(5);accepted.append(s)
            start=time.perf_counter()
            def echo(s):
                with s:
                    b=drain(s);require(b==PAYLOAD,'server payload mismatch');s.sendall(b)
            if mode=='serial':
                for s in accepted:echo(s)
            elif mode=='thread':
                with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:list(pool.map(echo,accepted))
            elif mode=='selector':
                with selectors.DefaultSelector() as sel:
                    for s in accepted:s.setblocking(False);sel.register(s,selectors.EVENT_READ,bytearray())
                    deadline=time.monotonic()+15
                    while sel.get_map():
                        require(time.monotonic()<deadline,'selector timeout')
                        for key,mask in sel.select(.2):
                            s=key.fileobj;buf=key.data
                            if mask&selectors.EVENT_READ:
                                try:b=s.recv(4096)
                                except BlockingIOError:continue
                                if b:buf.extend(b)
                                else:require(buf==PAYLOAD,'selector payload mismatch');sel.modify(s,selectors.EVENT_WRITE,memoryview(buf))
                            else:
                                try:count=s.send(buf)
                                except BlockingIOError:continue
                                if count==len(buf):sel.unregister(s);s.close()
                                else:sel.modify(s,selectors.EVENT_WRITE,buf[count:])
            elif mode=='asyncio':
                async def main():
                    async def one(s):
                        with s:
                            s.setblocking(False);loop=asyncio.get_running_loop();buf=bytearray()
                            while (b:=await loop.sock_recv(s,4096)):buf.extend(b)
                            require(buf==PAYLOAD,'asyncio payload mismatch');await loop.sock_sendall(s,buf)
                    await asyncio.wait_for(asyncio.gather(*(one(s) for s in accepted)),15)
                asyncio.run(main())
            else:raise ValueError(mode)
            elapsed=time.perf_counter()-start
            require(parent.poll(15),'client validation timed out');label,vals=parent.recv();require(label=='result',str(vals))
            require(len(vals)==n,'not all replies verified')
            peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            p95=sorted(vals)[(95*n+99)//100-1]
            print(mode,n,baseline,peak,round(n/elapsed,2),round(p95,4),n*len(PAYLOAD),flush=True)
        finally:
            for s in accepted:s.close()
            parent.close();c.join(2)
            if c.is_alive():c.terminate();c.join()
def io_compare():
    print('model clients baseline_RSS_KiB peak_RSS_KiB requests_per_s client_p95_ms verified_bytes')
    for mode in ('serial','thread','selector','asyncio'):
        rows=[]
        for n in (8,32,64):
            p=subprocess.run([sys.executable,__file__,'bench',mode,str(n)],capture_output=True,text=True,check=True,timeout=40)
            row=p.stdout.strip();print(row,flush=True);rows.append(row.split())
        slope=(int(rows[-1][3])-int(rows[0][3]))/(64-8)
        print(mode,'estimated peak RSS slope KiB/active client',round(slope,3))
    print('PASS: 12 workloads; server dispatch throughput, client send-to-EOF p95 and process peak RSS measured; RSS excludes kernel memory.')
def edge_and_pressure():
    for edge in (False,True):
        a,b=socket.socketpair()
        with a,b,select.epoll() as ep:
            a.setblocking(False);b.sendall(b'0123456789');ep.register(a,select.EPOLLIN|(select.EPOLLET if edge else 0))
            require(ep.poll(.3),'first readiness missing');first=a.recv(4);second=ep.poll(.15)
            require(bool(second)!=edge,'LT/ET unexpected readiness')
            rest=b''
            while True:
                try:rest+=a.recv(4)
                except BlockingIOError:break
            require(first+rest==b'0123456789','read integrity')
            print('ET' if edge else 'LT','first',len(first),'second readiness',bool(second),'drained to EAGAIN',len(rest))
    data=bytes(range(48));source,relay_in=socket.socketpair();relay_out,sink=socket.socketpair()
    with source,relay_in,relay_out,sink:
        relay_in.setblocking(False);relay_out.setblocking(False);sink.setblocking(False)
        source.sendall(data);source.shutdown(socket.SHUT_WR)
        pending=bytearray();received=bytearray();paused=False;end=False;maximum=0;pause_events=0
        for tick in range(200):
            if not paused and not end:
                try:b=relay_in.recv(6)
                except BlockingIOError:b=None
                if b==b'':end=True
                elif b:pending.extend(b)
            maximum=max(maximum,len(pending))
            if pending:
                try:k=relay_out.send(pending[:2]);del pending[:k]
                except BlockingIOError:pass
            time.sleep(.004)
            try:received.extend(sink.recv(2))
            except BlockingIOError:pass
            old=paused;paused=len(pending)>2 if paused else len(pending)>=8
            if paused and not old:pause_events+=1
            print('tick',tick,'application queued',len(pending),'paused',paused)
            if end and not pending and len(received)==len(data):break
        require(received==data and pause_events>0,'slow-reader backpressure validation failed')
        print('Maximum application output queue before drain:',maximum,'bytes; pause events:',pause_events,'; all bytes verified')
if __name__=='__main__':
    if sys.argv[1]=='bench':bench(sys.argv[2],int(sys.argv[3]))
    elif sys.argv[1]=='7':io_compare()
    elif sys.argv[1]=='8':edge_and_pressure()
