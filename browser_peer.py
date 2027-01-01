"""Temporary HTTPS peer for a real browser DNS/connection timing experiment."""
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import sys, ssl
PAGE=b"""<!doctype html><html><head><title>CNNP Browser Timing</title><link rel="icon" href="data:,"></head><body><h1>25220040072_06: Browser connection timing</h1><pre id="evidence">waiting</pre>
<script>
function summarize(p) {
  return {type:p.entryType, name:p.name, protocol:p.nextHopProtocol,
    dns_ms:p.domainLookupEnd-p.domainLookupStart,
    tcp_ms:(p.secureConnectionStart||p.connectEnd)-p.connectStart,
    tls_ms:p.secureConnectionStart?p.connectEnd-p.secureConnectionStart:0,
    ttfb_ms:p.responseStart-p.requestStart,
    transfer_ms:p.responseEnd-p.responseStart,
    bytes:p.transferSize, duration_ms:p.duration,
    secure_start:p.secureConnectionStart};
}
try {
 const xhr=new XMLHttpRequest();
 // Synchronous request in this isolated test, prior to page load completion;
 // same URL and no-store headers require a second network request.
 xhr.open("GET",location.href,false);
 xhr.send();
 if(xhr.status!==200) throw Error("Warm HTTP status "+xhr.status);
 window.addEventListener("load",()=>{
   const nav=performance.getEntriesByType("navigation")[0];
   const warm=performance.getEntriesByType("resource").filter(x=>x.name===location.href && x.initiatorType==="xmlhttprequest").pop();
   if(warm) document.getElementById("evidence").textContent=JSON.stringify({cold:summarize(nav),warm:summarize(warm)},null,2);
   else document.getElementById("evidence").textContent="No resource timing entry";
 });
} catch(e) {document.getElementById("evidence").textContent=String(e);}
</script></body></html>"""
class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def do_GET(self):
        print('REQUEST',self.client_address[0],self.client_address[1],self.path,self.connection.version(),flush=True)
        self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Content-Length',str(len(PAGE))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(PAGE)
    def log_message(self,*args): pass
if __name__=='__main__':
    server=ThreadingHTTPServer(('10.12.0.2',8443),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(sys.argv[1],sys.argv[2]);server.socket=ctx.wrap_socket(server.socket,server_side=True)
    print('HTTPS listening',flush=True);server.serve_forever()
