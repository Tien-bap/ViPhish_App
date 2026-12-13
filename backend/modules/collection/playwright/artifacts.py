"""Bounded artifacts, numeric identity, exclusive files and atomic directory publication."""
import os
from pathlib import Path
import shutil
import tempfile
import uuid


class Bundle:
    def __init__(self,root,url_id):
        self.root=Path(root).resolve();self.url_id=int(url_id)
        self.parent=self.root/str(self.url_id)
        self.parent.mkdir(parents=True,exist_ok=True)
        if self.parent.is_symlink() or self.parent.resolve().parent!=self.root:
            raise ValueError('Unsafe artifact directory')
        self.staging=Path(tempfile.mkdtemp(prefix='.staging_',dir=self.parent))
        self.files={};self.sizes={};self.published=False

    def write(self,name,data,limit):
        if name not in ('page.html','dom.json','text.txt','screenshot.png','metadata.json'):raise ValueError('Invalid artifact filename')
        if not isinstance(data,bytes):data=data.encode('utf-8')
        if len(data)>limit:raise ValueError('Artifact size limit exceeded: '+name)
        temporary=self.staging/(name+'.tmp')
        with temporary.open('xb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(temporary,self.staging/name)
        self.files[name]=str(self.staging/name);self.sizes[name]=len(data)

    def publish(self,capture_id):
        # UUID suffix also preserves any uncommitted orphan from an abrupt machine/process crash.
        destination=self.parent/('capture_'+str(capture_id).zfill(6)+'_'+(getattr(self,'publication_token',None) or uuid.uuid4().hex[:12]))
        if destination==self.staging and self.published:return self.files
        if destination.exists() or destination.is_symlink():raise FileExistsError(destination)
        os.rename(self.staging,destination)
        self.staging=destination;self.published=True
        self.files={name:str(destination/name) for name in self.files}
        return self.files

    def discard_empty(self):
        if not self.files and not self.published:
            if not self.staging.exists():
                return
            for p in self.staging.glob('*.tmp'):p.unlink()
            self.staging.rmdir()

    def discard(self):
        """Remove an unpublished attempt bundle before a bounded navigation retry."""
        if self.published:raise RuntimeError('Cannot discard a published artifact bundle')
        if not self.staging.exists():
            self.files.clear();self.sizes.clear();return
        if self.staging.is_symlink() or self.staging.resolve().parent!=self.parent.resolve():
            raise ValueError('Unsafe artifact staging directory')
        shutil.rmtree(self.staging)
        self.files.clear();self.sizes.clear()
