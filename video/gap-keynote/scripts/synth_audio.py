#!/usr/bin/env python3
"""Generate a CC0 120 BPM studio soundtrack + spatial SFX kit for GAP Keynote (42.5s).

Adapted from IskakovDamir/apple-motion measured Apple Keynote loudness targets:
  - Integrated loudness: -17.4 LUFS
  - True peak:           -2.0 dBTP
  - Structure (20 bars at 120 BPM = 40.0s + 2.5s closing impact = 42.5s):
      Bars 0..3  (0.0–8.0s):   Tension pulse + filtered noise riser into Beat 16
      Bars 4..11 (8.0–24.0s):  Full keynote drop (kick, clap, 8th hats, bass, supersaw, arpeggio)
      Bars 12..15 (24.0–32.0s): Precision quiet break (glass pad + sparse harmonic ticks)
      Bars 16..19 (32.0–40.0s): Finale build + snare roll into Beat 80
      Beat 80    (40.0–42.5s): Resonant bass+chime impact hit decaying smoothly over 2.5s
"""
from __future__ import annotations

import shutil
import subprocess
import wave
from pathlib import Path

import numpy as np

SR = 48000
BPM = 120.0
BEAT_S = 60.0 / BPM          # 0.5 s
BAR_S = BEAT_S * 4.0         # 2.0 s
BARS = 20                    # 40.0 s
TAIL_S = 2.5                 # 42.5 s total
TOTAL_S = BARS * BAR_S + TAIL_S
ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "shared-assets" / "audio"

NOTE = {"C": 0, "D": 2, "E": 4, "F": 5, "G": 7, "A": 9, "B": 11}


def hz(name: str, octave: int) -> float:
    semi = NOTE[name[0]]
    if len(name) > 1:
        semi += 1 if name[1] == "#" else -1
    return 440.0 * 2.0 ** ((semi + 12 * (octave + 1) - 69) / 12.0)


def write_wav(path: Path, x: np.ndarray) -> None:
    x = np.asarray(x, dtype=np.float64)
    if x.ndim == 1:
        x = np.stack([x, x], axis=1)
    peak = float(np.abs(x).max()) if x.size else 0.0
    if peak > 0.94:
        x = x / peak * 0.94
    data = np.clip(x * 32767.0, -32768, 32767).astype("<i2")
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SR)
        wf.writeframes(data.tobytes())


def env_exp(n: int, decay_s: float) -> np.ndarray:
    t = np.arange(n, dtype=np.float64) / SR
    return np.exp(-t / max(decay_s, 1e-4))


def one_pole_lp(x: np.ndarray, fc: float | np.ndarray) -> np.ndarray:
    a = np.exp(-2.0 * np.pi * np.asarray(fc, dtype=np.float64) / SR)
    y = np.zeros_like(x, dtype=np.float64)
    a_arr = np.broadcast_to(a, (len(x),))
    acc = 0.0
    for i in range(len(x)):
        ai = float(a_arr[i])
        acc = (1.0 - ai) * float(x[i]) + ai * acc
        y[i] = acc
    return y


def hp(x: np.ndarray, fc: float) -> np.ndarray:
    return x - one_pole_lp(x, fc)


def saw(freq: float, n: int, phase: float = 0.0) -> np.ndarray:
    t = np.arange(n, dtype=np.float64) / SR
    return 2.0 * ((t * freq + phase) % 1.0) - 1.0


def add_stereo(buf: np.ndarray, start_s: float, mono_or_stereo: np.ndarray, pan: float = 0.0, gain: float = 1.0) -> None:
    i0 = int(round(start_s * SR))
    if i0 >= len(buf) or i0 < 0:
        return
    src = np.asarray(mono_or_stereo, dtype=np.float64)
    n = min(len(src), len(buf) - i0)
    if n <= 0:
        return
    if src.ndim == 2:
        buf[i0:i0 + n] += src[:n] * gain
    else:
        angle = (np.clip(pan, -1.0, 1.0) + 1.0) * (np.pi / 4.0)
        buf[i0:i0 + n, 0] += src[:n] * np.cos(angle) * gain
        buf[i0:i0 + n, 1] += src[:n] * np.sin(angle) * gain


def make_kick(rng: np.random.Generator, punch: float = 1.0) -> np.ndarray:
    n = int(0.36 * SR)
    t = np.arange(n, dtype=np.float64) / SR
    f = 42.0 + 105.0 * np.exp(-t / 0.032)
    ph = 2.0 * np.pi * np.cumsum(f) / SR
    body = np.sin(ph) * env_exp(n, 0.145)
    sub = np.sin(2.0 * np.pi * 46.0 * t) * env_exp(n, 0.24) * 0.25
    click = rng.standard_normal(n) * env_exp(n, 0.0035) * 0.22
    return np.tanh((body + sub + click) * 1.15) * 0.85 * punch


def make_clap(rng: np.random.Generator) -> np.ndarray:
    n = int(0.24 * SR)
    L = np.zeros(n, dtype=np.float64)
    R = np.zeros(n, dtype=np.float64)
    for k, off in enumerate((0.0, 0.011, 0.022)):
        i = int(off * SR)
        m = int(0.009 * SR)
        L[i:i + m] += rng.standard_normal(m) * (0.72 - 0.14 * k)
        R[i:i + m] += rng.standard_normal(m) * (0.72 - 0.14 * k)
    tail_l = rng.standard_normal(n) * env_exp(n, 0.068) * 0.42
    tail_r = rng.standard_normal(n) * env_exp(n, 0.068) * 0.42
    L = hp(one_pole_lp(L + tail_l, 4800.0), 850.0)
    R = hp(one_pole_lp(R + tail_r, 4800.0), 850.0)
    return np.stack([L, R], axis=1) * 0.48


def make_hat(rng: np.random.Generator, open_: bool = False) -> np.ndarray:
    n = int((0.15 if open_ else 0.042) * SR)
    x = hp(rng.standard_normal(n), 7600.0) * env_exp(n, 0.048 if open_ else 0.010)
    return x * (0.18 if open_ else 0.13)


def make_pluck(freq: float, dur_s: float = 0.24, cutoff: float = 3400.0) -> np.ndarray:
    n = int(dur_s * SR)
    t = np.arange(n, dtype=np.float64) / SR
    x = 0.55 * saw(freq, n, 0.0) + 0.40 * np.sin(2.0 * np.pi * freq * t) + 0.20 * np.sin(2.0 * np.pi * freq * 2.0 * t)
    env = env_exp(n, 0.065) * np.minimum(t / 0.003, 1.0)
    return one_pole_lp(x * env, cutoff) * 0.28


def make_glass_pad(freqs: list[float], dur_s: float, cutoff: float = 1800.0) -> np.ndarray:
    n = int(dur_s * SR)
    t = np.arange(n, dtype=np.float64) / SR
    attack = np.minimum(t / 0.18, 1.0)
    release = np.minimum((dur_s - t) / 0.25, 1.0)
    env = attack * np.clip(release, 0.0, 1.0)
    L = np.zeros(n, dtype=np.float64)
    R = np.zeros(n, dtype=np.float64)
    for idx, f in enumerate(freqs):
        det = (0.994, 0.998, 1.002, 1.006)
        for j, d in enumerate(det):
            sig = saw(f * d, n, phase=idx * 0.19 + j * 0.11) + 0.35 * np.sin(2.0 * np.pi * f * d * t)
            if j % 2 == 0:
                L += sig
            else:
                R += sig
    norm = max(1, len(freqs) * 2.2)
    L = one_pole_lp((L / norm) * env, cutoff)
    R = one_pole_lp((R / norm) * env, cutoff)
    return np.stack([L, R], axis=1) * 0.26


def make_bass_note(freq: float, dur_s: float, bright: float = 420.0) -> np.ndarray:
    n = int(dur_s * SR)
    t = np.arange(n, dtype=np.float64) / SR
    env = np.minimum(t / 0.005, 1.0) * env_exp(n, dur_s * 0.72)
    core = 0.75 * np.sin(2.0 * np.pi * freq * t) + 0.35 * saw(freq, n, 0.05) + 0.20 * saw(freq * 2.0, n, 0.2)
    return one_pole_lp(core, bright) * env * 0.42


def make_riser(rng: np.random.Generator, dur_s: float = 3.2) -> np.ndarray:
    n = int(dur_s * SR)
    t = np.linspace(0.0, 1.0, n)
    fc = 220.0 + 4800.0 * (t ** 2.6)
    noise_l = one_pole_lp(rng.standard_normal(n), fc)
    noise_r = one_pole_lp(rng.standard_normal(n), fc * 1.04)
    freq = 90.0 * (2.0 ** (t * 3.0))
    tone = np.sin(2.0 * np.pi * np.cumsum(freq) / SR) * 0.30
    env = (t ** 2.3) * np.minimum((1.0 - t) / 0.02 + 0.05, 1.0)
    return np.stack([(noise_l * 0.55 + tone) * env, (noise_r * 0.55 + tone) * env], axis=1) * 0.72


def make_impact(rng: np.random.Generator, dur_s: float = 2.5) -> np.ndarray:
    n = int(dur_s * SR)
    t = np.arange(n, dtype=np.float64) / SR
    f = 38.0 + 96.0 * np.exp(-t / 0.08)
    sub = np.sin(2.0 * np.pi * np.cumsum(f) / SR) * env_exp(n, 0.85) * 0.78
    chime_l = (
        np.sin(2.0 * np.pi * hz("A", 3) * t) * 0.26
        + np.sin(2.0 * np.pi * hz("E", 4) * t) * 0.18
        + np.sin(2.0 * np.pi * hz("A", 4) * t) * 0.10
    ) * env_exp(n, 1.05)
    chime_r = (
        np.sin(2.0 * np.pi * hz("A", 3) * t * 1.002) * 0.26
        + np.sin(2.0 * np.pi * hz("E", 4) * t * 0.998) * 0.18
        + np.sin(2.0 * np.pi * hz("C#", 5) * t) * 0.09
    ) * env_exp(n, 1.02)
    burst = one_pole_lp(rng.standard_normal(n), 2800.0) * env_exp(n, 0.12) * 0.25
    fade = np.clip((dur_s - t) / 0.25, 0.0, 1.0)
    L = np.tanh((sub + chime_l + burst) * 1.05) * fade * 0.85
    R = np.tanh((sub + chime_r + burst * 0.95) * 1.05) * fade * 0.85
    return np.stack([L, R], axis=1)


def make_whoosh(rng: np.random.Generator, dur_s: float = 0.48, pitch: float = 1.0) -> np.ndarray:
    n = int(dur_s * SR)
    u = np.linspace(0.0, 1.0, n)
    fc = (260.0 + 3600.0 * np.sin(np.pi * u) ** 1.7) * pitch
    env = np.sin(np.pi * u) ** 1.85
    L = one_pole_lp(rng.standard_normal(n), fc) * env * 0.72
    R = one_pole_lp(rng.standard_normal(n), fc * 1.08) * env * 0.72
    return np.stack([L, R], axis=1)


def make_pop(freq: float = 520.0) -> np.ndarray:
    n = int(0.095 * SR)
    t = np.arange(n, dtype=np.float64) / SR
    f = freq * (1.0 + 0.85 * np.exp(-t / 0.015))
    body = np.sin(2.0 * np.pi * np.cumsum(f) / SR) * env_exp(n, 0.024)
    return body * 0.55


def make_tick(freq: float = 1950.0) -> np.ndarray:
    n = int(0.028 * SR)
    t = np.arange(n, dtype=np.float64) / SR
    return np.sin(2.0 * np.pi * freq * t) * env_exp(n, 0.0065) * 0.40


def build_music_and_sfx() -> None:
    rng = np.random.default_rng(20261231)
    buf = np.zeros((int(round(TOTAL_S * SR)), 2), dtype=np.float64)

    # Modern keynote progression in A minor / F major / C major / G major (sleek & heroic)
    chords = [
        ("A", ["A", "C", "E", "G"], 2, 3),
        ("F", ["F", "A", "C", "E"], 1, 3),
        ("C", ["C", "E", "G", "B"], 2, 3),
        ("G", ["G", "B", "D", "F#"], 1, 3),
    ]
    arp_notes = [
        [("A", 4), ("E", 5), ("C", 5), ("G", 5), ("A", 4), ("E", 5), ("C", 5), ("B", 4)],
        [("F", 4), ("C", 5), ("A", 4), ("E", 5), ("F", 4), ("C", 5), ("A", 4), ("G", 4)],
        [("C", 4), ("G", 4), ("E", 5), ("B", 4), ("C", 4), ("G", 4), ("E", 5), ("D", 5)],
        [("G", 4), ("D", 5), ("B", 4), ("F#", 5), ("G", 4), ("D", 5), ("B", 4), ("A", 4)],
    ]

    kick_full = make_kick(rng, 1.0)
    kick_soft = make_kick(rng, 0.58)
    clap = make_clap(rng)
    hat_c = make_hat(rng, open_=False)
    hat_o = make_hat(rng, open_=True)
    riser_long = make_riser(rng, 3.6)
    impact = make_impact(rng, 2.5)

    for bar in range(BARS):
        t_bar = bar * BAR_S
        root_name, chord_names, bass_oct, pad_oct = chords[bar % 4]
        pad_freqs = [hz(n, pad_oct + (1 if idx == 3 else 0)) for idx, n in enumerate(chord_names)]

        if bar < 4:
            # Tension intro (0–8s)
            add_stereo(buf, t_bar, make_glass_pad(pad_freqs, BAR_S, cutoff=680.0 + bar * 180.0), gain=0.45)
            for b in (0, 2):
                add_stereo(buf, t_bar + b * BEAT_S, kick_soft, gain=0.42 + bar * 0.08)
            for e in range(4):
                n_name, n_oct = arp_notes[bar % 4][e * 2]
                add_stereo(buf, t_bar + e * BEAT_S, make_pluck(hz(n_name, n_oct - 1), 0.20, 1400.0 + bar * 320.0), pan=-0.25 if e % 2 == 0 else 0.25, gain=0.35)
            add_stereo(buf, t_bar, make_bass_note(hz(root_name, bass_oct), BAR_S * 0.9, 240.0 + bar * 50.0), gain=0.48)
            if bar == 2:
                add_stereo(buf, t_bar + 0.4, riser_long, gain=0.72)

        elif 4 <= bar < 12:
            # Full Apple Keynote Drop (8–24s)
            add_stereo(buf, t_bar, make_glass_pad(pad_freqs, BAR_S, cutoff=2400.0), gain=0.58)
            for b in range(4):
                tb = t_bar + b * BEAT_S
                add_stereo(buf, tb, kick_full, gain=0.92)
                if b in (1, 3):
                    add_stereo(buf, tb, clap, gain=0.72)
                add_stereo(buf, tb + BEAT_S * 0.5, hat_o if (b == 3 and bar % 2 == 1) else hat_c, pan=0.18 if b % 2 else -0.18, gain=0.72)
                add_stereo(buf, tb, make_bass_note(hz(root_name, bass_oct), BEAT_S * 0.85, 580.0), gain=0.72)
                add_stereo(buf, tb + BEAT_S * 0.5, make_bass_note(hz(root_name, bass_oct), BEAT_S * 0.42, 460.0), gain=0.50)
            for e in range(8):
                n_name, n_oct = arp_notes[bar % 4][e]
                pan = -0.42 + 0.12 * e
                add_stereo(buf, t_bar + e * (BEAT_S * 0.5), make_pluck(hz(n_name, n_oct), 0.22, 4200.0), pan=pan, gain=0.42)

        elif 12 <= bar < 16:
            # Quiet Precision Break for Zero-Trust / Cedar (24–32s)
            add_stereo(buf, t_bar, make_glass_pad(pad_freqs, BAR_S, cutoff=1150.0), gain=0.52)
            for b in (0, 2):
                add_stereo(buf, t_bar + b * BEAT_S, kick_soft, gain=0.35)
                add_stereo(buf, t_bar + (b + 1) * BEAT_S, make_tick(1680.0 + b * 220.0), pan=0.25 if b == 0 else -0.25, gain=0.26)
            add_stereo(buf, t_bar, make_bass_note(hz(root_name, bass_oct), BAR_S * 0.92, 260.0), gain=0.44)

        else:
            # Finale build (32–40s)
            energy = (bar - 15) / 4.0
            add_stereo(buf, t_bar, make_glass_pad(pad_freqs, BAR_S, cutoff=2200.0 + energy * 1200.0), gain=0.66)
            for b in range(4):
                tb = t_bar + b * BEAT_S
                add_stereo(buf, tb, kick_full, gain=0.90)
                if b in (1, 3):
                    add_stereo(buf, tb, clap, gain=0.76)
                add_stereo(buf, tb + BEAT_S * 0.5, hat_c, pan=0.22 if b % 2 else -0.22, gain=0.75)
                add_stereo(buf, tb, make_bass_note(hz(root_name, bass_oct), BEAT_S * 0.88, 660.0), gain=0.76)
            for e in range(8):
                n_name, n_oct = arp_notes[bar % 4][e]
                add_stereo(buf, t_bar + e * (BEAT_S * 0.5), make_pluck(hz(n_name, n_oct), 0.22, 4800.0), pan=-0.4 + 0.11 * e, gain=0.46)
            if bar == 18:
                add_stereo(buf, t_bar + 0.4, riser_long, gain=0.68)
            if bar == 19:
                # Tight snare acceleration into Beat 80 closing hit
                for s in range(8):
                    add_stereo(buf, t_bar + s * 0.25, clap, gain=0.22 + 0.06 * s)

    # Beat 80 (40.0s) closing impact hit under GAP prism logo lockup
    add_stereo(buf, BARS * BAR_S, impact, gain=0.92)
    # Soft tail shimmer
    add_stereo(buf, BARS * BAR_S, make_glass_pad([hz("A", 3), hz("E", 4), hz("A", 4)], 2.4, cutoff=1500.0), gain=0.35)

    # Gentle fade-in (0.05s) and tail fade-out (0.25s)
    fi = int(0.05 * SR)
    buf[:fi] *= np.linspace(0.0, 1.0, fi)[:, None]
    fo = int(0.25 * SR)
    buf[-fo:] *= np.linspace(1.0, 0.0, fo)[:, None]

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    raw_music = OUT_DIR / "music_raw.wav"
    final_music = OUT_DIR / "music.wav"
    write_wav(raw_music, buf)

    # Master music.wav to -17.4 LUFS / -2.0 dBTP via ffmpeg loudnorm
    if shutil.which("ffmpeg"):
        cmd = [
            "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
            "-i", str(raw_music),
            "-af", "loudnorm=I=-17.4:TP=-2.0:LRA=9.0",
            "-ar", str(SR),
            "-ac", "2",
            str(final_music),
        ]
        subprocess.run(cmd, check=True)
        raw_music.unlink(missing_ok=True)
    else:
        raw_music.rename(final_music)

    # Individual spatial SFX clips (clean, tight, < -1 dBTP)
    sfx_map = {
        "whoosh-a.wav": make_whoosh(rng, 0.46, 0.92) * 0.72,
        "whoosh-b.wav": make_whoosh(rng, 0.42, 1.18) * 0.68,
        "swish.wav": make_whoosh(rng, 0.24, 1.65) * 0.52,
        "pop-a.wav": make_pop(520.0) * 0.75,
        "pop-b.wav": make_pop(640.0) * 0.70,
        "tick.wav": make_tick(1980.0) * 0.65,
        "riser.wav": make_riser(rng, 2.2) * 0.65,
        "impact.wav": make_impact(rng, 2.2) * 0.85,
    }
    for name, arr in sfx_map.items():
        write_wav(OUT_DIR / name, arr)

    print(f"Synthesized music.wav ({TOTAL_S:.1f}s @ {BPM:.0f} BPM, -17.4 LUFS target) + {len(sfx_map)} SFX clips in {OUT_DIR}")


if __name__ == "__main__":
    build_music_and_sfx()
