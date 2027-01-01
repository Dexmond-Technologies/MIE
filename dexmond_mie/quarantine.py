import os
import re
import stat
import json
import time
import hashlib
import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger('DEXMOND_MIE')

# Stored files are XOR-ed with one fixed byte (obfuscation, NOT encryption:
# anyone with the file can undo it) so they are not run by accident and not
# re-flagged by scans while sitting in quarantine. Restore undoes it exactly.
XOR_KEY = 0xA5
CHUNK_SIZE = 1024 * 1024

# Quarantine IDs are locally generated 16-char hex digests. Validating the
# shape blocks path-traversal (e.g. "../../etc/passwd") through the id.
_QID_RE = re.compile(r'^[a-f0-9]{16}$')


class QuarantineManager:
    '''Moves a flagged file into the quarantine folder: writes a copy XOR-ed
    with XOR_KEY, deletes the original, keeps the metadata for restore.'''

    def __init__(self, quarantine_dir: str = './quarantine'):
        os.makedirs(quarantine_dir, exist_ok=True)
        self.dir = os.path.realpath(quarantine_dir)

    @staticmethod
    def _xor_copy_fds(src_fd: int, dst_fd: int):
        with os.fdopen(src_fd, 'rb') as fin, os.fdopen(dst_fd, 'wb') as fout:
            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break
                fout.write(bytes(b ^ XOR_KEY for b in chunk))

    @staticmethod
    def _open_regular_nofollow(file_path: str, expected_stat: Optional[Tuple[int, int]] = None) -> int:
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
        # Check lstat first for platforms without O_NOFOLLOW (e.g., Windows)
        st_l = os.lstat(file_path)
        if stat.S_ISLNK(st_l.st_mode):
            raise OSError(f'Refusing to follow symlink: {file_path}')
        if not stat.S_ISREG(st_l.st_mode):
            raise OSError(f'Refusing non-regular file: {file_path}')
        fd = os.open(file_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f'Refusing non-regular file: {file_path}')
            if expected_stat is not None and (st.st_dev, st.st_ino) != expected_stat:
                raise OSError(f'File changed between scan and quarantine: {file_path}')
            return fd
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _open_exclusive_nofollow(dest_path: str) -> int:
        parent = os.path.dirname(dest_path) or '.'
        if os.path.islink(parent):
            raise OSError(f'Refusing to restore into symlink directory: {parent}')
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0))
        return os.open(dest_path, flags, 0o600)

    def add(self, file_path: str, results: Optional[Dict] = None,
            expected_stat: Optional[Tuple[int, int]] = None) -> Dict:
        file_path = os.path.abspath(file_path)
        src_fd = self._open_regular_nofollow(file_path, expected_stat=expected_stat)
        qid = hashlib.sha256(f'{file_path}|{time.time_ns()}'.encode()).hexdigest()[:16]
        data_path = os.path.join(self.dir, qid + '.qtn')
        try:
            dst_fd = self._open_exclusive_nofollow(data_path)
        except Exception:
            os.close(src_fd)
            raise
        self._xor_copy_fds(src_fd, dst_fd)
        os.remove(file_path)
        results = results or {}
        meta = {
            'id': qid,
            'filename': os.path.basename(file_path),
            'original_path': file_path,
            'quarantined_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'verdict': results.get('verdict', 'UNKNOWN'),
            'score': results.get('score', 0),
            'sha256': results.get('hashes', {}).get('sha256', '')}
        meta_path = os.path.join(self.dir, qid + '.json')
        meta_fd = self._open_exclusive_nofollow(meta_path)
        with os.fdopen(meta_fd, 'w', encoding='utf-8') as f:
            json.dump(meta, f, indent=2)
        logger.info(f'Quarantined {file_path} as {qid}')
        return meta

    def list(self) -> List[Dict]:
        items = []
        for name in os.listdir(self.dir):
            if name.endswith('.json'):
                try:
                    with open(os.path.join(self.dir, name)) as f:
                        items.append(json.load(f))
                except (OSError, json.JSONDecodeError):
                    continue
        return sorted(items, key=lambda x: x.get('quarantined_at', ''), reverse=True)

    def _safe_path(self, qid: str, suffix: str) -> str:
        '''Resolves a store path for qid, rejecting anything that escapes the dir.'''
        if not _QID_RE.match(qid):
            raise KeyError(qid)
        path = os.path.realpath(os.path.join(self.dir, qid + suffix))
        if os.path.commonpath([path, self.dir]) != self.dir:
            raise KeyError(qid)
        return path

    def _meta(self, qid: str) -> Dict:
        meta_path = self._safe_path(qid, '.json')
        if not os.path.isfile(meta_path):
            raise KeyError(qid)
        with open(meta_path) as f:
            return json.load(f)

    def restore(self, qid: str) -> str:
        meta = self._meta(qid)
        orig = meta['original_path']
        base, ext = os.path.splitext(orig)
        candidates = [orig, f'{base}.restored{ext}'] + [
            f'{base}.restored.{i}{ext}' for i in range(1, 100)
        ]
        src_path = self._safe_path(qid, '.qtn')
        src_fd = self._open_regular_nofollow(src_path)
        dst_fd = None
        dest = None
        try:
            for cand in candidates:
                if os.path.lexists(cand):
                    continue
                try:
                    dst_fd = self._open_exclusive_nofollow(cand)
                    dest = cand
                    break
                except FileExistsError:
                    continue
            if dst_fd is None or dest is None:
                raise FileExistsError(f'Could not allocate safe restore path for {orig}')
        except Exception:
            os.close(src_fd)
            raise
        self._xor_copy_fds(src_fd, dst_fd)
        self._remove(qid)
        logger.info(f'Restored quarantine item {qid} to {dest}')
        return dest

    def delete(self, qid: str):
        self._meta(qid)
        self._remove(qid)
        logger.info(f'Deleted quarantine item {qid}')

    def _remove(self, qid: str):
        for suffix in ('.qtn', '.json'):
            path = self._safe_path(qid, suffix)
            if os.path.isfile(path):
                os.remove(path)
