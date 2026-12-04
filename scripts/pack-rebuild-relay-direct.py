#!/usr/bin/env python3
"""Regenerate or verify the byte-exact, offline DIRECT Python payload."""
import argparse
import hashlib
import json
import lzma
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    '../modules/relay-l2tp/node-artifacts/l2tp/ensure-xl2tpd-unit.py',
    'rebuildRelayStockRuntime.py',
    'rebuildRelayPackageGuard.py',
    'rebuildRelayReplacement.py',
    'rebuildRelayDirectHost.py',
    'rebuildTransitMainWindow.py',
    'rebuildTransitMainSession.py',
    'rebuildTransitMainRuntime.py',
    'rebuildTransitMainHost.py',
    'rebuildTransitMainWire.py',
    'rebuildTransitDirectReceipt.py',
    'rebuildTransitMainReceiver.py',
)
DIRECT_COUNT = 5
PACKED_MAX = 512 * 1024
SOURCE_MAX = 4 * 1024 * 1024
MAP_INLINE_MAX = 120 * 1024
# Reversible, fixed byte dictionary; the checked manifest carries the table
# used by the receiver. Reserved bytes must not occur in the original source.
TOKENS = (b'ROLLBACK_DRIFT', b'IN_FLIGHT', b'RUNTIME_UNPROVED', b'need(', b"['", b"']", b'.get(',
          b' and ', b' is not None', b' is None', b' not ', b'    ', b'None,', b'return ', b'before',
          b'backup', b'def ', b' == ', b' != ', b' or ', b' in ', b' for ', b' and', b' not', b'\n\n',
          b'backup[', b'paths[', b'after', b'record', b'unit(', b'if ', b'self.', b'raise ',
          b'CANDIDATE_INVALID', b'PREREQUISITE', b'generation', b'request', b'PACKAGE_', b'Refusal(',
          b'data', b'encode(', b'observ', b'remove_generation', b'value')
INDENT_BASE = 160
WORD_CODES = (*range(255, 226, -1), *range(225, 210, -1))  # 226 already occurs in UTF-8 source


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='verify the existing payload and manifest')
    mode.add_argument('--measure', action='store_true', help='run the stock compressor without writing artifacts')
    parser.add_argument('--root', type=Path, default=ROOT, help='source tree (e.g. an offline staged integration tree)')
    args = parser.parse_args()
    services = args.root.resolve() / 'src/services'
    payload_path = services / 'rebuildRelayDirectPayload.xz'
    manifest_path = services / 'rebuildRelayDirectPayload.json'
    files = [(services / path).read_bytes() for path in SOURCES]
    source = b''.join(files[:DIRECT_COUNT])
    main_source = b''.join(files[DIRECT_COUNT:])
    if not 0 < len(source) <= SOURCE_MAX:
        raise SystemExit('DIRECT source size exceeds receiver limit')
    for path, data in zip(SOURCES, files, strict=True):
        compile(data, path, 'exec')
    table = {i: b'\n' + b'    ' * (i - INDENT_BASE) for i in range(INDENT_BASE + 1, INDENT_BASE + 17)}
    table.update(zip(WORD_CODES[:len(TOKENS)], TOKENS, strict=True))
    if set(source) & table.keys():
        raise SystemExit('DIRECT source contains reserved dictionary bytes')
    indent = rb'\n(?: {4}){1,16}(?= *[^ \n])'
    transformed = re.sub(indent, lambda m: bytes([INDENT_BASE + (len(m[0]) - 1) // 4]), source)
    for code, token in zip(WORD_CODES, TOKENS):
        transformed = transformed.replace(token, bytes([code]))
    if args.check:
        existing = json.loads(manifest_path.read_text())
        payload = payload_path.read_bytes()
        length = existing['directSize']
        if type(length) is not int or not 0 < length < len(payload):
            raise SystemExit('DIRECT payload section size is invalid')
        packed, main_packed = payload[:length], payload[length:]
    else:
        packed = lzma.compress(transformed, filters=[dict(id=lzma.FILTER_LZMA2, preset=9 | lzma.PRESET_EXTREME,
                                                       dict_size=2**20, pb=0, nice_len=120)])
        main_packed = lzma.compress(main_source, preset=6)
    rows = [{'path': path, 'size': len(data), 'sha256': sha(data)}
            for path, data in zip(SOURCES, files, strict=True)]
    manifest = {
        'sources': rows[:DIRECT_COUNT],
        'sha256': sha(packed),
        'directSize': len(packed),
        'main': {'sources': rows[DIRECT_COUNT:], 'sha256': sha(main_packed), 'size': len(main_packed)},
        'dictionary': {str(k): v.decode('ascii') for k, v in table.items()},
    }
    if not 0 < len(packed) <= PACKED_MAX:
        raise SystemExit('DIRECT compressed size exceeds receiver limit')
    # The stock codec still supplies the inline size. The command builder
    # checks actual shell argv (including NUL) and uses bounded stdin if it
    # cannot fit; large encoded size is no longer a reason to reject a pack.
    assert 120**139 >= 256**120
    encoded_size = (len(packed) + 119) // 120 * 139
    xz = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=16777216)
    transformed_check = xz.decompress(packed, max_length=len(source) + 1)
    if not xz.eof or xz.unused_data or len(transformed_check) > len(source):
        raise SystemExit('DIRECT payload is not one bounded XZ stream')
    decoded = b''.join(table.get(b, bytes([b])) for b in transformed_check)
    if decoded != source:
        raise SystemExit('DIRECT payload source mismatch')
    if lzma.decompress(main_packed, memlimit=16777216) != main_source:
        raise SystemExit('MAIN payload source mismatch')
    body = json.dumps(manifest, indent=2) + '\n'
    if args.check:
        if manifest_path.read_text() != body:
            raise SystemExit('DIRECT payload manifest is stale')
    elif not args.measure:
        payload_path.write_bytes(packed + main_packed)
        manifest_path.write_text(body)
    print(f'DIRECT exact sources={DIRECT_COUNT} source bytes={len(source)} packed bytes={len(packed)} '
          f'encoded bytes={encoded_size} sha256={manifest["sha256"]} map stdin={encoded_size > MAP_INLINE_MAX}; '
          f'MAIN exact sources={len(files) - DIRECT_COUNT} packed bytes={len(main_packed)} sha256={manifest["main"]["sha256"]}')


if __name__ == '__main__':
    main()
