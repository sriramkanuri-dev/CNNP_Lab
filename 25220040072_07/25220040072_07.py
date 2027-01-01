from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from models import early
def main():
    if len(sys.argv)>1 and int(sys.argv[1])!=7: raise SystemExit('Wrong experiment number')
    result=early(7)
    text='\n'.join(map(str,result))+'\n'
    print(text,end='')
    Path(__file__).with_name('25220040072_07_result.txt').write_text(text)
if __name__=='__main__': main()
