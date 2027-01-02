"""Bounded local evidence hashing and portable directory integrity manifests."""
from collections import Counter
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
from studio_common import Field, Operation, Report, export_report, read_local, strict_json

MAX_FILES=10000
MAX_BYTES=16*1024**3
ALGORITHMS=("sha256","sha384","sha512","sha3_256","sha3_384","sha3_512")
COLS=("path","size","digest","status")


def root_dir(path):
    p=Path(path).expanduser().absolute()
    if p.is_symlink() or not p.is_dir() or getattr(p.lstat(),"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0): raise ValueError("Select a regular directory")
    return p.resolve()


def safe_relative(value):
    if not isinstance(value,str) or not value or len(value)>1024 or "\\" in value or ":" in value or "\x00" in value:
        raise ValueError("Invalid manifest path")
    p=PurePosixPath(value)
    if p.is_absolute() or any(x in ("", ".", "..") for x in value.split("/")):
        raise ValueError("Manifest path must remain inside selected directory")
    return p


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _regular(info):
    return stat.S_ISREG(info.st_mode) and not getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0)


def file_hash(path,algo,budget):
    before=path.lstat()
    if not _regular(before): raise ValueError("Not a regular non-link file")
    if before.st_size>budget: raise ValueError("Hashing exceeds configured byte budget")
    h=hashlib.new(algo);count=0
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0)
    if os.name=="nt":
        from windows_file import open_readonly
        fd=open_readonly(path)
    else:
        fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as f:
        begin=os.fstat(f.fileno())
        # Windows path-stat and descriptor-stat identities are not directly
        # comparable. The native handle denies writes/deletes and leaf reparsing.
        locked=path.lstat()
        if not _regular(begin) or not _regular(locked) or _signature(before)!=_signature(locked) or begin.st_size!=locked.st_size or (os.name!="nt" and _signature(before)!=_signature(begin)):
            raise ValueError("File changed before hashing")
        for chunk in iter(lambda:f.read(1024*1024),b""):
            count+=len(chunk)
            if count>budget: raise ValueError("Hashing exceeds configured byte budget")
            h.update(chunk)
        end=os.fstat(f.fileno())
        after=path.lstat()
        if count!=begin.st_size or not _regular(after) or _signature(before)!=_signature(after) or _signature(begin)!=_signature(end):
            raise ValueError("File changed during hashing")
    return count,h.hexdigest()


def scan(path,algo):
    if algo not in ALGORITHMS: raise ValueError("Unsupported algorithm")
    root=root_dir(path);rows=[];total=0;skipped=0;visited=0
    def onerror(exc): raise exc
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=onerror):
        directory=Path(directory)
        dirs.sort();files.sort()
        for name in dirs[:]:
            p=directory/name;meta=p.lstat()
            if p.is_symlink() or getattr(meta,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0):
                dirs.remove(name);skipped+=1
        visited+=len(dirs)+len(files)
        if visited>MAX_FILES*2: raise ValueError("Directory traversal limit exceeded")
        for name in files:
            p=directory/name;relative=p.relative_to(root).as_posix();safe_relative(relative)
            meta=p.lstat()
            if not stat.S_ISREG(meta.st_mode) or p.is_symlink() or getattr(meta,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0):
                skipped+=1;continue
            if len(rows)>=MAX_FILES: raise ValueError("Manifest file limit exceeded")
            size,digest=file_hash(p,algo,MAX_BYTES-total);total+=size
            rows.append({"path":relative,"size":size,"digest":digest,"status":"Hashed"})
    rows.sort(key=lambda r:r["path"])
    return rows,total,skipped


def manifest(v):
    rows,total,skipped=scan(v["root"],v["algorithm"])
    return Report("Directory integrity manifest",COLS,rows,{"Files":len(rows),"Bytes":total,"Skipped links / special":skipped},notes=["Export JSON as the portable baseline. Store it separately from the evidence directory; SHA digest checks integrity, not origin or chain of custody. Select a quiescent trusted directory."],metadata={"manifest":"clutch-directory/v1","algorithm":v["algorithm"],"skipped":skipped})


def parse_manifest(path):
    doc=strict_json(read_local(path,16*1024*1024).decode("utf-8-sig"))
    if not isinstance(doc,dict) or doc.get("schema")!="clutch-report/v1": raise ValueError("Invalid CLUTCH report")
    meta=doc.get("metadata");rows=doc.get("rows")
    if not isinstance(meta,dict) or meta.get("manifest")!="clutch-directory/v1" or meta.get("algorithm") not in ALGORITHMS or not isinstance(rows,list) or len(rows)>MAX_FILES: raise ValueError("Invalid integrity manifest")
    algo=meta["algorithm"];expected={}
    for row in rows:
        if not isinstance(row,dict): raise ValueError("Invalid manifest record")
        relative=str(safe_relative(row.get("path")));size=row.get("size");digest=row.get("digest")
        if relative in expected or type(size) is not int or not 0<=size<=MAX_BYTES or not isinstance(digest,str) or len(digest)!=hashlib.new(algo).digest_size*2 or any(c not in "0123456789abcdef" for c in digest): raise ValueError("Invalid or duplicate manifest record")
        expected[relative]=(size,digest)
    return algo,expected


def verify(v):
    algo,expected=parse_manifest(v["manifest"])
    # Walk selected directory independently; never open untrusted manifest paths.
    current,total,skipped=scan(v["root"],algo)
    actual={r["path"]:(r["size"],r["digest"]) for r in current};rows=[]
    for path in sorted(set(expected)|set(actual)):
        old,new=expected.get(path),actual.get(path)
        mark="Added" if old is None else "Missing" if new is None else "Match" if old==new else "Modified"
        rows.append({"path":path,"size":new[0] if new else old[0],"digest":new[1] if new else "","expected":old[1] if old else "","status":mark})
    stats=Counter(r['status'] for r in rows)
    return Report("Integrity verification",("path","size","status","digest","expected"),rows,{"Matches":stats['Match'],"Modified":stats['Modified'],"Missing":stats['Missing'],"Added":stats['Added'],"Skipped":skipped},dict(stats),["Differences reflect the selected snapshots, not proof of malicious activity. Baseline authenticity must be established separately. Symlinks and special files are never hashed."],metadata={"algorithm":algo,"bytes_hashed":total})


def compare_manifests(v):
    algo,a=parse_manifest(v["baseline"]); new_algo,b=parse_manifest(v["current"])
    if algo!=new_algo: raise ValueError("Manifest algorithms must match")
    from collections import defaultdict
    removed,added=defaultdict(list),defaultdict(list)
    for path in a.keys()-b.keys(): removed[a[path]].append(path)
    for path in b.keys()-a.keys(): added[b[path]].append(path)
    rows=[]
    for path in sorted(a.keys()|b.keys()):
        old,new=a.get(path),b.get(path)
        status="Added" if old is None else "Missing" if new is None else "Match" if old==new else "Modified"
        candidates=removed[new] if old is None else added[old] if new is None else []
        reciprocal=len(added[new] if old is None else removed[old] if new is None else [])
        rows.append(dict(path=path,status=status,baseline_size=old[0] if old else None,current_size=new[0] if new else None,
            baseline_digest=old[1] if old else "",current_digest=new[1] if new else "",candidate_count=len(candidates),
            candidate_path=candidates[0] if len(candidates)==1 and reciprocal==1 else "",
            relocation="Possible unique match" if len(candidates)==1 and reciprocal==1 else "Ambiguous" if candidates else ""))
    counts=Counter(r["status"] for r in rows)
    return Report("Manifest evidence comparison",("path","status","baseline_size","current_size","baseline_digest","current_digest","candidate_count","candidate_path","relocation"),rows,
        dict(counts),dict(counts),["Compares validated local manifest records without opening referenced paths. Equal size and digest indicate a possible relocation, not proof of a move, authenticity or custody. Ambiguous duplicate candidates are not paired."],metadata={"algorithm":algo})


def duplicate_manifest(v):
    """Group equal size/digest records without opening referenced evidence."""
    algo,entries=parse_manifest(v["manifest"])
    from collections import defaultdict
    groups=defaultdict(list)
    for path,identity in entries.items():
        groups[identity].append(path)
    duplicates=[(key,sorted(paths)) for key,paths in groups.items() if len(paths)>1]
    duplicates.sort(key=lambda item:(-item[0][0]*(len(item[1])-1),item[0]))
    rows=[]; repeated=0
    for number,((size,digest),paths) in enumerate(duplicates,1):
        repeated+=size*(len(paths)-1)
        for path in paths:
            rows.append(dict(group=number,path=path,size=size,digest=digest,group_size=len(paths)))
    return Report("Manifest duplicate content",("group","path","size","digest","group_size"),rows,
        {"Manifest paths":len(entries),"Duplicate groups":len(duplicates),"Paths in duplicate groups":len(rows),"Logical repeated bytes":repeated},
        {"Paths in duplicate groups":len(rows),"Other paths":len(entries)-len(rows)},
        ["Groups contain records with equal size and digest in the supplied manifest. No referenced evidence was opened or deleted. Logical repeated bytes counts all but one path per group; it is not recoverable disk space (hard links, compression and sparse files can change storage use). Verify baseline authenticity separately."],
        metadata={"algorithm":algo,"analysis":"manifest-duplicates/v1"})


def operations(_backend=None):
    return [Operation("Build integrity manifest","Recursively hash up to 10,000 regular files / 16 GiB. Export a baseline to another directory.",(Field("root","Evidence directory","directory"),Field("algorithm","Algorithm","choice","sha256",ALGORITHMS)),manifest),Operation("Verify baseline","Re-hash a selected directory and identify matching, added, missing and modified files.",(Field("root","Evidence directory","directory"),Field("manifest","Baseline JSON","file")),verify), Operation("Compare evidence manifests","Compare two validated manifests and identify possible path relocations without opening evidence files.",(Field("baseline","Baseline manifest JSON","file"),Field("current","Current manifest JSON","file")),compare_manifests), Operation("Identify duplicate content","Group matching size and digest records from one validated manifest without opening or deleting evidence.",(Field("manifest","Manifest JSON","file"),),duplicate_manifest)]
