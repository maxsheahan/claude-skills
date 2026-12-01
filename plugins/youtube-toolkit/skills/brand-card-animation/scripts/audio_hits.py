#!/usr/bin/env python3
"""Measure a sting or bumper's RMS envelope and list the hits a card animation should land on.

The envelope is RMS in fixed steps (100 ms by default), in dBFS. A "hit" is a step whose level jumps by at
least --rise dB over the quietest of the previous --look steps AND sits within --floor dB of the loudest step.
Two hits closer than --gap seconds keep only the first. The report also names where the energy stops holding
(last step within --hold dB of the peak) and where the audio falls silent (first step after which nothing
rises above --silence dBFS). Those two times bound the motion: land everything before the hold ends, and do
not animate into the silence.

  python audio_hits.py sting.wav                 # table + hit list
  python audio_hits.py bumper.wav --json hits.json
  python audio_hits.py bumper.wav --curve        # also print the whole envelope, one line per step

Needs numpy. Reads 16, 24 and 32 bit PCM and 32/64 bit float wav, mono or multichannel, including
WAVE_FORMAT_EXTENSIBLE. Anything else (mp3, aac) must be converted first: ffmpeg -i in.mp3 -c:a pcm_s16le out.wav.
"""
import argparse
import json
import pathlib
import struct
import sys

import numpy as np


def read_wav(path: pathlib.Path):
    """Parse the RIFF chunks directly. The stdlib wave module rejects WAVE_FORMAT_EXTENSIBLE (tag 65534),
    which is what many logo stings and bumpers are (24 bit stereo, 48 kHz), so it cannot be relied on."""
    data = path.read_bytes()
    if data[:4] != b'RIFF' or data[8:12] != b'WAVE':
        sys.exit(f'{path}: not a RIFF/WAVE file; convert first (ffmpeg -i in -c:a pcm_s16le out.wav)')
    fmt = raw = None
    i = 12
    while i + 8 <= len(data):
        cid, size = data[i:i + 4], struct.unpack('<I', data[i + 4:i + 8])[0]
        body = data[i + 8:i + 8 + size]
        if cid == b'fmt ':
            fmt = body
        elif cid == b'data':
            raw = body
        i += 8 + size + (size & 1)
    if fmt is None or raw is None:
        sys.exit(f'{path}: missing fmt or data chunk')
    tag, ch, rate = struct.unpack('<HHI', fmt[:8])
    bits = struct.unpack('<H', fmt[14:16])[0]
    if tag == 0xFFFE and len(fmt) >= 26:
        tag = struct.unpack('<H', fmt[24:26])[0]          # first two bytes of the SubFormat GUID
    width = bits // 8
    raw = raw[:len(raw) - len(raw) % (width * ch)]
    if tag == 3 and width in (4, 8):
        x = np.frombuffer(raw, '<f4' if width == 4 else '<f8').astype(np.float64)
    elif tag == 1 and width == 2:
        x = np.frombuffer(raw, '<i2').astype(np.float64) / 32768.0
    elif tag == 1 and width == 3:
        b = np.frombuffer(raw, np.uint8).reshape(-1, 3).astype(np.int32)
        v = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        x = np.where(v & 0x800000, v - 0x1000000, v).astype(np.float64) / 8388608.0
    elif tag == 1 and width == 4:
        x = np.frombuffer(raw, '<i4').astype(np.float64) / 2147483648.0
    else:
        sys.exit(f'{path}: unsupported wav (format tag {tag}, {bits} bit); convert to 16 bit PCM first')
    if x.size == 0:
        sys.exit(f'{path}: no audio frames')
    return x.reshape(-1, ch).mean(axis=1), rate


def envelope(x, rate, step):
    hop = max(1, int(round(rate * step)))
    n = int(np.ceil(len(x) / hop))
    pad = np.zeros(n * hop)
    pad[:len(x)] = x
    rms = np.sqrt((pad.reshape(n, hop) ** 2).mean(axis=1))
    return 20 * np.log10(np.maximum(rms, 1e-9))


def find_hits(db, step, rise, look, floor, gap):
    peak = db.max()
    hits = []
    for i in range(len(db)):
        prev = db[max(0, i - look):i]
        base = prev.min() if prev.size else -120.0
        if db[i] - base >= rise and db[i] >= peak - floor:
            t = round(i * step, 3)
            if not hits or t - hits[-1]['t'] >= gap:
                kind = 'onset' if not prev.size or base <= -90 else 'hit'
                hits.append({'t': t, 'db': round(float(db[i]), 1), 'jump': round(float(db[i] - base), 1), 'kind': kind})
    return hits


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('wav', type=pathlib.Path)
    ap.add_argument('--step', type=float, default=0.10, help='envelope step in seconds (default 0.10)')
    ap.add_argument('--rise', type=float, default=4.0, help='dB jump over the recent minimum that counts as a hit')
    ap.add_argument('--look', type=int, default=3, help='steps of history the jump is measured against')
    ap.add_argument('--floor', type=float, default=24.0, help='hits must be within this many dB of the peak')
    ap.add_argument('--gap', type=float, default=0.30, help='minimum seconds between two hits')
    ap.add_argument('--hold', type=float, default=6.0, help='dB under the peak that still counts as holding energy')
    ap.add_argument('--silence', type=float, default=-50.0, help='dBFS under which a step counts as silent')
    ap.add_argument('--curve', action='store_true', help='print the whole envelope')
    ap.add_argument('--json', type=pathlib.Path, help='write the report to this file')
    a = ap.parse_args()

    if not a.wav.exists():
        sys.exit(f'{a.wav}: not found')
    x, rate = read_wav(a.wav)
    dur = len(x) / rate
    db = envelope(x, rate, a.step)
    peak_i = int(db.argmax())
    hold_end = max(i for i in range(len(db)) if db[i] >= db[peak_i] - a.hold) * a.step
    loud = [i for i in range(len(db)) if db[i] > a.silence]
    silent_from = (loud[-1] + 1) * a.step if loud else 0.0
    hits = find_hits(db, a.step, a.rise, a.look, a.floor, a.gap)

    rep = {'file': str(a.wav), 'duration': round(dur, 3), 'rate': rate, 'step': a.step,
           'peak': {'t': round(peak_i * a.step, 3), 'db': round(float(db[peak_i]), 1)},
           'hold_end': round(hold_end, 3), 'silent_from': round(min(silent_from, dur), 3),
           'hits': hits, 'params': {k: getattr(a, k) for k in ('rise', 'look', 'floor', 'gap', 'hold', 'silence')}}

    print(f"{a.wav.name}: {dur:.2f} s at {rate} Hz, RMS in {a.step * 1000:.0f} ms steps")
    print(f"  peak {rep['peak']['db']} dBFS at {rep['peak']['t']:.2f} s; energy holds to {rep['hold_end']:.2f} s;"
          f" silent from {rep['silent_from']:.2f} s")
    print(f"  {len(hits)} hits: " + (', '.join(f"{h['t']:.2f}" for h in hits) or 'none (lower --rise or --floor)'))
    for h in hits:
        print(f"    {h['t']:6.2f} s  {h['db']:6.1f} dBFS  +{h['jump']:>5} dB  {h['kind']}")
    if not [h for h in hits if h['kind'] == 'hit']:
        print(f"  no hits after the onset: this is a swell, not a hit track. Pace the motion inside 0 to"
              f" {rep['hold_end']:.2f} s (the hold) and let it settle before the decay.")
    if a.curve:
        for i, v in enumerate(db):
            print(f"  {i * a.step:6.2f}  {v:6.1f}  " + '#' * max(0, int((v + 60) / 1.5)))
    if a.json:
        a.json.write_text(json.dumps(rep, indent=1))
        print(f'  wrote {a.json}')


if __name__ == '__main__':
    main()
