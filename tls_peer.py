import sys,socket,ssl,time,json
mode,cert,key,size=sys.argv[1:]; size=int(size)
if mode=='server':
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
    with socket.socket() as s:
        s.settimeout(150); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('10.12.0.2',12345)); s.listen()
        with ctx.wrap_socket(s.accept()[0],server_side=True) as c:
            start=time.monotonic(); count=0
            while count<size:
                data=c.recv(min(65536,size-count))
                if not data: raise RuntimeError('premature EOF')
                if data!=b'x'*len(data): raise RuntimeError('corrupt data')
                count+=len(data)
            elapsed=time.monotonic()-start; c.sendall(b'OK'); print(json.dumps(dict(bytes=count,mbps=count*8/elapsed/1e6,version=c.version(),cipher=c.cipher())))
else:
    ctx=ssl.create_default_context(cafile=cert)
    with socket.socket() as s:
        s.settimeout(150); s.setsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,b'reno'); s.connect(('10.12.0.2',12345))
        with ctx.wrap_socket(s,server_hostname='cnnp.test') as c:
            mss=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG); c.sendall(b'x'*size); ack=c.recv(2); ack+=c.recv(2-len(ack)) if len(ack)==1 else b''; assert ack==b'OK'; print(json.dumps(dict(mss=mss,version=c.version(),cipher=c.cipher())))
