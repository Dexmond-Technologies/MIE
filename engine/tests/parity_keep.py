"""Every input a parity test finds different is listed with its SHA-256 and, within a size cap,
kept (reviewer r-01, B-4448 point 6, 2026-11-29; incident INC-2026-11-29-MIE-INPUTS: the inputs
behind the night of 2026-11-25's differences were deleted and could only be regenerated).

For each differing input (and each KNOWN KD-1 input of archive_parity), and for EVERY input of a
batch on which the probe failed or gave unreadable lines (B-4454 K-1: one of them may be what
broke the probe):
  - one line in <folder>/notes.jsonl: file, note (what was done to it), why (difference, known
    KD-1, batch with a probe failure, unreadable lines), sha256, seed, size, kept, and what the
    test adds (e.g. kd1);
  - a copy of the input in <folder>, until the copies reach the cap (MIE_PARITY_KEEP_MAX_BYTES,
    default 256 MiB); past the cap the line says kept false, reason "not kept (cap)";
  - one log line "DIFFERING INPUT <file> sha256 <hex> ..." for the first 1,000, then a count.
With no folder given (a push run), only the log lines are written.
The folder holds generated test files only (damaged copies of the tests' own harmless bases).
"""
import hashlib
import json
import os

PRINT_LIMIT = 1000
PROBE_FAILURE = 'batch with a probe failure'
UNREADABLE = 'unreadable lines'


def batch_problem(code, unreadable):
    """Why every input of a batch must be listed and kept although it may not differ: the probe
    ended with a non-zero exit code on the batch, or some of its lines could not be read (r-01,
    B-4454 K-1). '' when neither."""
    return '; '.join(([PROBE_FAILURE] if code != 0 else []) + ([UNREADABLE] if unreadable else []))


def why(reason, problem):
    return f'{reason}; {problem}' if problem else reason


class Keeper:
    def __init__(self, test, folder, seed):
        self.test, self.folder, self.seed = test, folder or '', seed
        self.cap = int(os.environ.get('MIE_PARITY_KEEP_MAX_BYTES', str(256 * 1024 * 1024)))
        self.listed = self.kept = self.kept_bytes = self.over_cap = 0
        self.by_why = {}

    def keep(self, name, data, note, why='difference', **more):
        digest = hashlib.sha256(data).hexdigest()
        self.listed += 1
        self.by_why[why] = self.by_why.get(why, 0) + 1
        kept = False
        if self.folder:
            os.makedirs(self.folder, exist_ok=True)
            if self.kept_bytes + len(data) <= self.cap:
                with open(os.path.join(self.folder, name), 'wb') as f:
                    f.write(data)
                self.kept += 1
                self.kept_bytes += len(data)
                kept = True
            else:
                self.over_cap += 1
            line = {'file': name, 'note': note, 'why': why, 'sha256': digest, 'seed': self.seed, 'size': len(data),
                    'kept': kept}
            if not kept:
                line['reason'] = 'not kept (cap)'
            line.update(more)
            with open(os.path.join(self.folder, 'notes.jsonl'), 'a', encoding='utf-8') as f:
                f.write(json.dumps(line) + '\n')
        if self.listed <= PRINT_LIMIT:
            where = ('kept' if kept else 'NOT KEPT (cap)') if self.folder else 'not kept (no folder given)'
            print(f'DIFFERING INPUT {name} sha256 {digest} size {len(data)} ({why}): {where}')
        return digest

    def summary(self):
        unprinted = max(0, self.listed - PRINT_LIMIT)
        place = (f'listed in {os.path.join(self.folder, "notes.jsonl")}; {self.kept} kept '
                 f'({self.kept_bytes} bytes), {self.over_cap} not kept (cap {self.cap} bytes)'
                 if self.folder else 'no folder given: listed in this log only')
        reasons = ', '.join(f'{why}: {n}' for why, n in sorted(self.by_why.items())) or 'none'
        print(f'{self.test}: {self.listed} inputs listed ({reasons}), {place}'
              + (f'; {unprinted} not printed here (over {PRINT_LIMIT})' if unprinted else ''))
