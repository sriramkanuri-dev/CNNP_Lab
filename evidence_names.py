"""Use original guide headings to give evidence descriptive names."""
import re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def title(n,j):
    if n<=11 and j==3: return 'python_execution'
    if n<=11 and j==5: return 'network_verification'
    prefix=f'25220040072_{n:02d}'
    raw=(ROOT/prefix/(prefix+'_guide.txt')).read_text().replace('\f','\n')
    m=re.search(rf'^STAGE\s+{j}\s*[-—–]\s*(.+)$',raw,re.MULTILINE)
    if not m: raise ValueError(f'No guide heading for experiment {n}, step {j}')
    name=re.sub(r'[^a-z0-9]+','_',m[1].lower()).strip('_')
    return name
