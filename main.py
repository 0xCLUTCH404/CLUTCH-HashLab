import hashlib,sys
from pathlib import Path
def digest(data): return hashlib.sha256(data).hexdigest()
if __name__=='__main__': print(digest(Path(sys.argv[1]).read_bytes()))
