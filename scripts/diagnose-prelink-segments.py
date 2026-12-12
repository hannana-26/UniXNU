#!/usr/bin/env python3
"""Read-only prelink segment budget report. Writes JSON to stdout, never images.

Default configuration comes from the existing unixnu state (Context's read-only
status mode). --config accepts an already merged board JSON. For standalone
inspection supply --native, --cache, --roots-json, --kit-dir and --cache-sha256.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

# Imported build helpers must not create __pycache__ in the inspected tree.
sys.dont_write_bytecode = True


def align(value, page=0x4000):
    return (value + page - 1) & -page


def const_budget(root, native_const, native_last, occupied):
    """Match Layout's placements, including occupancy crossing the root start.

    occupied rows contain begin/end/owner/segment. A negative excess is free
    headroom; zero means an exact fit. Sizes are VM spans, not section sums.
    """
    base, limit = root['va'], root['va'] + root['size']
    relevant = [row for row in occupied if row['begin'] < limit and row['end'] > base]
    blocker = min(relevant, key=lambda row: (max(base, row['begin']), row['end'])) if relevant else None
    stop = max(base, blocker['begin']) if blocker else limit
    const_end = base + native_const['size']
    last_begin = align(const_end)
    last_end = last_begin + native_last['size']
    return {'root_begin': base, 'root_end': limit, 'first_blocker': blocker,
            'free_run': stop - base, 'const_end': const_end,
            'lastdata_const_begin': last_begin, 'lastdata_const_end': last_end,
            'const_excess_bytes': const_end - stop,
            'combined_excess_bytes': last_end - stop,
            'const_overlaps_retained': any(base < row['end'] and row['begin'] < const_end for row in relevant),
            'lastdata_const_overlaps_retained': any(last_begin < row['end'] and row['begin'] < last_end for row in relevant),
            'combined_outside_root': last_end > limit}


def self_test():
    root = {'va': 0x10000, 'size': 0x20000}
    blocker = {'begin': 0x18000, 'end': 0x19000, 'owner': 'test', 'segment': '__DATA_CONST'}
    size = lambda n: {'size': n}
    exact = const_budget(root, size(0x4001), size(0), [blocker])
    assert exact['lastdata_const_begin'] == 0x18000
    assert exact['combined_excess_bytes'] == 0
    tail = const_budget(root, size(0x4001), size(0x4000), [blocker])
    assert tail['combined_excess_bytes'] == 0x4000
    assert not tail['const_overlaps_retained'] and tail['lastdata_const_overlaps_retained']
    headroom = const_budget(root, size(0x4000), size(0x1000), [blocker])
    assert headroom['combined_excess_bytes'] == -0x3000
    crossing = dict(blocker, begin=0xf000, end=0x11000)
    crossed = const_budget(root, size(0x1000), size(0), [crossing])
    assert crossed['free_run'] == 0 and crossed['const_overlaps_retained']
    outside = dict(blocker, begin=0xf000, end=0x10000)
    assert const_budget(root, size(0x1000), size(0), [outside])['first_blocker'] is None
    empty = const_budget(root, size(0x20000), size(0), [])
    assert empty['combined_excess_bytes'] == 0 and not empty['combined_outside_root']
    assert const_budget(root, size(0x20001), size(1), [])['combined_outside_root']
    print(json.dumps({'self_test': 'passed', 'cases': 7}))


def image_report(path, data, image):
    return {'path': str(path.resolve()), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest(), 'kind': image.kind,
            'base': image.base, 'segments': image.segments, 'sections': image.sections}


def diagnose(args):
    work = args.work.resolve()
    independent = all((args.native, args.cache, args.roots_json, args.kit_dir, args.cache_sha256))
    board, context = {}, None
    if args.config:
        board = json.loads(args.config.read_text(encoding='utf-8'))
    elif not independent:
        from unixnu.cli import parser
        from unixnu.config import Context
        # status disables state writes and profile fetching; do not use defconfig.
        context = Context(parser().parse_args(['status']))
        if context.work.resolve() != work:
            raise ValueError(f'configured work {context.work} does not match --work {work}')
        board = context.board
    spec = board.get('kernel', {}).get('prelink', {})
    native = args.native or work / 'tree' / spec['kernel']
    if args.cache:
        cache = args.cache
    elif spec.get('kernelcache'):
        cache = work / 'tree' / spec['kernelcache']
    else:
        out_root = context.out_root if context else Path(__file__).resolve().parents[1] / 'out'
        cache = out_root / 'ipsw' / board['ipsw']['build'] / 'kernelcache.decompressed'
    pin = args.cache_sha256 or spec.get('kernelcache_sha256')
    if not pin:
        raise ValueError('kernelcache SHA-256 pin is required (--cache-sha256 or merged kernel.prelink configuration)')
    cache_data = cache.read_bytes()
    digest = hashlib.sha256(cache_data).hexdigest()
    if digest.lower() != pin.lower():
        raise ValueError(f'kernelcache SHA-256 mismatch: expected {pin}, actual {digest}')
    kit = args.kit_dir or work / 'tree/kits/XnuPrelink'
    sys.path.insert(0, str(kit.resolve()))
    from kc_image import Image
    from fileset_emit import dependency_closure
    roots = json.loads(args.roots_json.read_text(encoding='utf-8')) if args.roots_json else spec.get('roots', [])
    if not isinstance(roots, list) or not all(isinstance(root, str) for root in roots):
        raise ValueError('roots must be a JSON list of bundle identifiers')
    native_data = native.read_bytes()
    cache_image, native_image = Image(cache_data), Image(native_data)
    input_kind = 'native'
    if 'com.apple.kernel' in native_image.entries:
        native_image = Image(native_data, native_image.entries['com.apple.kernel'][1])
        input_kind = 'fileset-baseline'
    closure = dependency_closure(cache_image, roots)
    occupied = []
    for name, (_, offset) in cache_image.entries.items():
        if name == 'com.apple.kernel' or closure is not None and name not in closure:
            continue
        for segment in Image(cache_data, offset).segments:
            if segment['size'] and segment['name'] != '__LINKEDIT':
                occupied.append({'begin': segment['va'], 'end': segment['va'] + segment['size'],
                                 'owner': name, 'segment': segment['name']})
    occupied.sort(key=lambda row: (row['begin'], row['end'], row['owner']))
    native_segments = {s['name']: s for s in native_image.segments}
    cache_segments = {s['name']: s for s in cache_image.segments}
    budget = const_budget(cache_segments['__DATA_CONST'], native_segments['__DATA_CONST'],
                          native_segments['__LASTDATA_CONST'], occupied)
    return {'diagnostic': 'prelink-segments-v1', 'read_only': True,
            'units': 'bytes; addresses and sizes are decimal JSON integers',
            'excess_sign': 'positive = overflow; negative = headroom',
            'work': str(work), 'kit_dir': str(kit.resolve()), 'input_kind': input_kind,
            'kernelcache_pin_verified': True, 'expected_kernelcache_sha256': pin,
            'native': image_report(native, native_data, native_image),
            'kernelcache': image_report(cache, cache_data, cache_image),
            'roots': roots, 'closure': sorted(closure) if closure is not None else None,
            'closure_count': len(closure) if closure is not None else None,
            'retained_occupied_segments': occupied, 'data_const_budget': budget}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    for option in ('native', 'cache', 'roots-json', 'kit-dir', 'config'):
        parser.add_argument('--' + option, type=Path)
    parser.add_argument('--cache-sha256')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.work:
        parser.error('--work is required unless --self-test is selected')
    try:
        result = diagnose(args)
    except Exception as error:
        print(json.dumps({'diagnostic': 'prelink-segments-v1', 'read_only': True,
                          'error': f'{type(error).__name__}: {error}'}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
