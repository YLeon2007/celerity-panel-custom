"""TEST-only offline math over original ProbeWindow observations.

Not a sampler or a validator of native evidence. Read a copied
activation-progress.jsonl with its timing fields and replay one phase.
"""
import hashlib
import json
import re


_LANES = ('default', 'geo', 'ppp')
_PHASES = ('apply-priority', 'apply-tail', 'apply-middle', 'delete-old')
_BASE = {'kind', 'phase', 'lane'}
_FLOW = _BASE | {'observedNs', 'status', 'path', 'evidenceSha256'}
_SUMMARY = _BASE | {'boundsNs'}
_ENVELOPE = {'nonce', 'seq', 'sha256', 'atNs'}
_MAX_LINE = 8192


class TimingRefused(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise TimingRefused('FIVE_INSERT_TIMING_' + reason)


def recompute(rows, phase):
    """Cross-check the three original summaries and report sampled intervals.

    A span starts at the first miss and ends at the last consecutive miss;
    the enclosing gap runs from the preceding success to the following one.
    Neither is a measurement of continuous downtime. Empty means no sampled
    misses, and one miss has zero miss span but a nonzero enclosing gap.
    """
    _require(phase in _PHASES and type(rows) is list and len(rows) <= 384, 'SCOPE')
    reports = {lane: [] for lane in _LANES}
    stamp, successes, misses, summaries = {}, {}, {}, {}
    for row in rows:
        _require(type(row) is dict and row.get('phase') == phase and row.get('lane') in _LANES, 'ROW_SCOPE')
        lane = row['lane']
        if row.get('kind') == 'insert-interruption':
            _require(row.keys() == _SUMMARY and lane not in summaries, 'SUMMARY')
            bounds = row['boundsNs']
            _require(type(bounds) is list and all(
                type(b) is list and len(b) == 4 and all(type(n) is int for n in b) for b in bounds), 'SUMMARY')
            summaries[lane] = bounds
            continue

        _require(row.get('kind') == 'insert-flow' and row.keys() == _FLOW and not summaries, 'FLOW')
        ns, status, path, digest = (row[k] for k in ('observedNs', 'status', 'path', 'evidenceSha256'))
        _require(type(ns) is int and ns > stamp.get(lane, -1), 'ORDER')
        _require(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest) is not None and
                 type(path) in (tuple, list) and ((status == 'ok' and path) or (status == 'miss' and not path)), 'SAMPLE')
        stamp[lane] = ns
        if status == 'miss':
            _require(lane in successes, 'OPEN_LEFT')
            first, _ = misses.get(lane, (ns, ns))
            misses[lane] = (first, ns)
        else:
            last_ok, count = successes.get(lane, (None, 0))
            if lane in misses:
                first, last = misses.pop(lane)
                reports[lane].append(dict(boundsNs=[last_ok, first, last, ns],
                                          missSampleSpanNs=last-first, enclosingOkGapNs=ns-last_ok))
            successes[lane] = (ns, count+1)

    _require(summaries.keys() == successes.keys() == reports.keys() and not misses and
             all(count >= 2 for _, count in successes.values()), 'INCOMPLETE')
    _require(all(summaries[lane] == [r['boundsNs'] for r in reports[lane]] for lane in _LANES), 'MISMATCH')
    return reports


def _unique(items):
    row = dict(items)
    _require(len(row) == len(items), 'DUPLICATE_KEY')
    return row


def _bad_constant(_):
    raise TimingRefused('FIVE_INSERT_TIMING_JOURNAL')


def recompute_journal(journal, phase):
    """Read a bounded binary file, checking the selected event hashes.

    atNs belongs to the host and is never used to calculate a guest interval.
    A matching hash checks the retained row, not the origin of the sample.
    """
    _require(phase in _PHASES, 'SCOPE')
    selected, expected_nonce = [], None
    for seq in range(1, 386):
        raw = journal.readline(_MAX_LINE + 1)
        if not raw:
            return recompute(selected, phase)
        _require(seq <= 384 and len(raw) <= _MAX_LINE and raw.endswith(b'\n'), 'JOURNAL')
        try:
            row = json.loads(raw, object_pairs_hook=_unique, parse_constant=_bad_constant)
        except (ValueError, RecursionError) as exc:
            if type(exc) is TimingRefused:
                raise
            raise TimingRefused('FIVE_INSERT_TIMING_JOURNAL') from None
        _require(type(row) is dict and _ENVELOPE <= row.keys() and type(row['nonce']) is str and
                 re.fullmatch(r'[a-f0-9]{32}', row['nonce']) is not None and type(row['seq']) is int and
                 row['seq'] == seq and type(row['atNs']) is int and row['atNs'] > 0, 'ENVELOPE')
        if expected_nonce is None:
            expected_nonce = row['nonce']
        _require(row['nonce'] == expected_nonce, 'ENVELOPE')
        if row.get('kind') not in ('insert-flow', 'insert-interruption') or row.get('phase') != phase:
            continue
        body = {k:v for k,v in row.items() if k not in _ENVELOPE}
        canonical = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
        _require(row['sha256'] == hashlib.sha256(canonical).hexdigest(), 'DIGEST')
        selected.append(body)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journal', type=argparse.FileType('rb'))
    parser.add_argument('phase', choices=_PHASES)
    args = parser.parse_args()
    try:
        with args.journal as file:
            report = recompute_journal(file, args.phase)
    except TimingRefused as exc:
        parser.exit(1, str(exc)+'\n')
    print(json.dumps(report, sort_keys=True))
