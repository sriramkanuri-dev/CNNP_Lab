"""Real Wireshark GUI capture on Niri, with packet/filter and focus validation."""
from pathlib import Path
import json, os, subprocess as sp, time, sys

def niri(*args, parse=False):
    p=sp.run(['niri','msg',*args],text=True,capture_output=True,check=True,timeout=10)
    return json.loads(p.stdout) if parse else p.stdout

def evidence(root, trace, expression, image, logfile):
    if 'niri' not in os.environ.get('XDG_CURRENT_DESKTOP','').lower():
        raise RuntimeError('This revision requires Niri for verified Wireshark window focus')
    trace=Path(trace)
    decode=['-d','tcp.port==12345,tls'] if trace.name=='tls.pcap' else ['-d','tcp.port==8443,tls'] if trace.name=='browser.pcap' else []
    p=sp.run(['tshark','-r',str(trace),*decode,'-Y',expression,'-T','fields','-e','frame.number'],
             capture_output=True,text=True,check=True,timeout=120)
    frames=[int(x) for x in p.stdout.splitlines() if x.isdigit()]
    if not frames: raise RuntimeError(f'{trace.name}: no packets match {expression}')
    # Configure columns through a command-line override, without modifying normal profiles.
    original=niri('--json','focused-window',parse=True)
    existing={w['id'] for w in niri('--json','windows',parse=True)}
    with logfile.open('w') as f:
        f.write(f'capture={trace.name}\nfilter={expression}\nmatching_packets={len(frames)}\nfirst_frame={frames[0]}\n'); f.flush()
        gui=sp.Popen(['wireshark','-r',str(trace),*decode,'-Y',expression,'-g',str(frames[0])],stdout=f,stderr=sp.STDOUT)
        try:
            deadline=time.monotonic()+45; window=None
            while time.monotonic()<deadline:
                if gui.poll() is not None: raise RuntimeError('Wireshark closed before screenshot')
                for w in niri('--json','windows',parse=True):
                    if w['id'] not in existing and 'wireshark' in ((w.get('app_id') or '')+' '+(w.get('title') or '')).lower() and trace.name in (w.get('title') or ''):
                        window=w; break
                if window: break
                time.sleep(.4)
            if not window: raise RuntimeError('No Wireshark capture window found for '+trace.name)
            niri('action','focus-window','--id',str(window['id']))
            # Enlarge the selected column, then verify focus before screenshot.
            niri('action','set-column-width','100%')
            time.sleep(3)
            current=niri('--json','focused-window',parse=True)
            if not current or current['id']!=window['id']: raise RuntimeError('Wireshark not focused')
            f.write('Focused window '+json.dumps(current)+'\n'); f.flush()
            sp.run(['bash',str(root/'capture.sh'),str(image)],check=True,timeout=30,stdout=f,stderr=sp.STDOUT)
            if niri('--json','focused-window',parse=True)['id']!=window['id']: raise RuntimeError('Window focus changed during capture')
            if not image.is_file() or image.stat().st_size<100: raise RuntimeError('Screenshot missing')
        finally:
            if gui.poll() is None:
                gui.terminate()
                try: gui.wait(8)
                except sp.TimeoutExpired: gui.kill(); gui.wait()
            if original and original.get('id') in {w['id'] for w in niri('--json','windows',parse=True)}:
                niri('action','focus-window','--id',str(original['id']))
    print(f'Wireshark evidence: {image.name}; {len(frames)} packets matched {expression}',flush=True)
