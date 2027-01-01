from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from models import later
def main():
    args=sys.argv[1:]
    steps=['version', 'encode', 'clean', 'flip', 'burst', 'test', 'multiple', 'line', 'ring', 'mesh', 'tree', 'compare']
    stage=args[-1] if args else '1'
    j=steps.index(stage)+1 if stage in steps else int(stage)
    results=later(17)
    if not 1<=j<=len(results): raise SystemExit('Invalid stage')
    print('25220040072_17 | Stage %02d'%j)
    print(results[j-1])
if __name__=='__main__': main()
