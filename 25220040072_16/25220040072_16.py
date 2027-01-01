from pathlib import Path
import subprocess,sys
if __name__=='__main__':
    if len(sys.argv)>1: print('Live guide stages share state; executing all ten stages in one isolated run.')
    root=Path(__file__).resolve().parent.parent
    raise SystemExit(subprocess.call([sys.executable,str(root/'live.py'),'16',str(Path(__file__).resolve().parent/'logs')]))
