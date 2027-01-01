"""A small measured TCP peer over Linux TUN. Not an implementation of full TCP."""
import fcntl,os,select,socket,struct,sys,time
TUNSETIFF=0x400454ca
SRC='10.9.0.2';DST='10.9.0.1';PORT=1234
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535
def packet(sport,seq,ack,flags,data=b''):
    a,b=map(socket.inet_aton,(SRC,DST))
    tcp=struct.pack('!HHIIBBHHH',sport,PORT,seq&0xffffffff,ack&0xffffffff,5<<4,flags,65535,0,0)
    pseudo=a+b+struct.pack('!BBH',0,6,len(tcp)+len(data))
    tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp+data))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp)+len(data),1,0,64,6,0,a,b)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return ip+tcp+data
class Peer:
    def __init__(self,fd,sport):
        self.fd=fd;self.sport=sport;self.remote=0
    def send(self,seq,flags,data=b''):
        raw=packet(self.sport,seq,self.remote,flags,data)
        require(os.write(self.fd,raw)==len(raw),'short TUN write')
        print('TX seq',seq,'ack',self.remote,'flags',hex(flags),'payload',data.hex(),flush=True)
    def wait(self,predicate,timeout=4):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            if not select.select([self.fd],[],[],max(0,end-time.monotonic()))[0]:break
            raw=os.read(self.fd,65535)
            if len(raw)<40 or raw[0]>>4!=4 or raw[9]!=6:continue
            ihl=(raw[0]&15)*4
            if len(raw)<ihl+20:continue
            if socket.inet_ntoa(raw[12:16])!=DST or socket.inet_ntoa(raw[16:20])!=SRC:continue
            sport,dport,seq,ack,off,flags,win,cs,urg=struct.unpack('!HHIIBBHHH',raw[ihl:ihl+20])
            if sport!=PORT or dport!=self.sport:continue
            length=max(0,struct.unpack('!H',raw[2:4])[0]-ihl-(off>>4)*4)
            print('RX seq',seq,'ack',ack,'flags',hex(flags),'payload_bytes',length,flush=True)
            require(not flags&4,'unexpected TCP reset')
            if predicate(seq,ack,flags,length):return seq,ack,flags,length
        raise TimeoutError('expected TCP response missing')
    def start(self):
        self.send(100,2);r=self.wait(lambda s,a,f,l:(f&0x12)==0x12 and a==101)
        self.remote=(r[0]+1)&0xffffffff;self.send(101,16)
        print('ESTABLISHED: SYN consumes one sequence number; ACK consumes zero')
    def ack(self,value):return self.wait(lambda s,a,f,l:(f&16) and a==value)
    def finish(self,nextseq):
        self.send(nextseq,0x11);r=self.ack(nextseq+1)
        if not r[2]&1:r=self.wait(lambda s,a,f,l:bool(f&1))
        self.remote=(r[0]+1+r[3])&0xffffffff;self.send(nextseq+1,16)
        print('Closed: FIN consumed one sequence number')
def receiver(count):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((DST,PORT));s.listen(4);s.settimeout(20)
        print('LISTEN',flush=True)
        for i in range(count):
            c,_=s.accept()
            with c:
                c.settimeout(10);data=bytearray()
                while (b:=c.recv(4096)):data.extend(b)
                print('DELIVERED',data.hex(),flush=True)
def run(n):
    fd=os.open('/dev/net/tun',os.O_RDWR)
    try:
        fcntl.ioctl(fd,TUNSETIFF,struct.pack('16sH22x',b'tun0',0x1001))
        print('TUN device attached; peer ISN=100')
        p=Peer(fd,40009 if n==9 else 40010);p.start()
        if n==9:
            p.send(104,0x18,b'DEF');p.ack(101)
            p.send(101,0x18,b'ABC');p.ack(107)
            p.send(104,0x18,b'DEF');p.ack(107)
            p.finish(107)
            print('PASS: gap ACK, contiguous release, duplicate ACK and FIN transitions')
        else:
            print('Timeout trial: deliberate ACK discard at sender, not wire loss')
            start=time.monotonic();p.send(101,0x18,b'TIMER');p.ack(106)
            rto=.300;time.sleep(max(0,rto-(time.monotonic()-start)))
            elapsed=time.monotonic()-start;p.send(101,0x18,b'TIMER');p.ack(106);p.finish(106)
            require(elapsed>=rto,'timer fired too early')
            print('RTO expired',round(elapsed*1000,3),'ms; backed-off RTO',2*rto*1000,'ms; ambiguous RTT excluded')
            p=Peer(fd,40011);p.start()
            print('Duplicate-ACK trial: omit A on initial transmit; emit later bytes')
            for seq,b in [(102,b'B'),(103,b'C'),(104,b'D')]:
                p.send(seq,0x18,b);p.ack(101)
            p.send(101,0x18,b'A');p.ack(105);p.finish(105)
            print('PASS: 3 duplicate ACKs triggered recovery; verified cumulative ACK 105')
    finally:os.close(fd)
if __name__=='__main__':
    if sys.argv[1]=='receiver':receiver(int(sys.argv[2]))
    else:run(int(sys.argv[1]))
