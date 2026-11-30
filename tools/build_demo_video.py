"""Build 1920x1080 30fps MP4 demo video combining Gemini 3.8 TTS audio and live screenshots."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Optional

from PIL import Image, ImageDraw, ImageFont

ROOT_DIR = Path(__file__).resolve().parent.parent
AUDIO_MANIFEST = ROOT_DIR / "docs" / "video_assets" / "audio" / "manifest.json"
FRAMES_DIR = ROOT_DIR / "docs" / "video_assets" / "frames"
TMP_DIR = ROOT_DIR / "docs" / "video_assets" / "tmp"
OUT_VIDEO = ROOT_DIR / "docs" / "eSIMGuard_Demo_Video.mp4"

W, H = 1920, 1080


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/Library/Fonts/Arial Bold.ttf",
        ]
        if bold
        else [
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/Library/Fonts/Arial.ttf",
        ]
    )
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _base_canvas() -> Image.Image:
    img = Image.new("RGB", (W, H), (2, 6, 23))  # #020617
    draw = ImageDraw.Draw(img)
    # Subtle studio grid lines
    for x in range(0, W, 80):
        draw.line([(x, 0), (x, H)], fill=(15, 23, 42), width=1)
    for y in range(0, H, 80):
        draw.line([(0, y), (W, y)], fill=(15, 23, 42), width=1)
    return img


def _draw_pill(draw: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, bg: tuple[int, int, int], fg: tuple[int, int, int]) -> None:
    font = _load_font(22, bold=True)
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x, y = xy
    draw.rounded_rectangle([x, y, x + tw + 36, y + th + 20], radius=20, fill=bg, outline=fg, width=2)
    draw.text((x + 18, y + 8), text, font=font, fill=fg)


def render_title_slide(out_path: Path) -> None:
    img = _base_canvas()
    draw = ImageDraw.Draw(img)
    _draw_pill(draw, (120, 110), "BUILD 2036 · 11th TiE Global Summit · Track 03: Digital Infrastructure", (8, 51, 68), (103, 232, 249))

    draw.text((120, 200), "eSIMGuard", font=_load_font(96, bold=True), fill=(248, 250, 252))
    draw.text(
        (120, 325),
        "AI-Resilient SM-DP+ Provisioning Firewall & Hardware Trust Layer",
        font=_load_font(38, bold=False),
        fill=(148, 163, 184),
    )

    cards = [
        (
            "1. AI SIM-Swap & LPA Hijacks",
            "Synthetic voice cloning & social-engineered support overrides trigger unauthorized ES2+/ES9+ eSIM downloads, breaking SMS/OTP trust.",
            (245, 158, 11),
        ),
        (
            "2. Rogue TCA v3.1 Profile Injection",
            "Tampered supply-chain profiles downgrade SCP03 -> SCP02, disable AKA SQN replay protection, or inject privileged JavaCard applets.",
            (244, 63, 94),
        ),
        (
            "3. Verifiable DPI Trust Rail (2036)",
            "Turns clean eUICC hardware attestation into short-lived ES256 Trust Tokens (IAL3) for Sovereign Cloud & DPI services.",
            (16, 185, 129),
        ),
    ]
    y0 = 460
    card_w = 520
    gap = 60
    for idx, (title, body, accent) in enumerate(cards):
        x0 = 120 + idx * (card_w + gap)
        draw.rounded_rectangle([x0, y0, x0 + card_w, y0 + 360], radius=20, fill=(15, 23, 42), outline=accent, width=3)
        draw.text((x0 + 32, y0 + 36), title, font=_load_font(28, bold=True), fill=accent)
        # Word wrap body manually
        words = body.split()
        lines: list[str] = []
        cur = ""
        for w in words:
            if len(cur + " " + w) <= 38:
                cur = (cur + " " + w).strip()
            else:
                lines.append(cur)
                cur = w
        if cur:
            lines.append(cur)
        for li, line in enumerate(lines):
            draw.text((x0 + 32, y0 + 100 + li * 38), line, font=_load_font(24), fill=(226, 232, 240))

    draw.text((120, 940), "Live at: https://esimguard-ai.onrender.com   |   GitHub: sachin234s/eSIMGuard-AI", font=_load_font(26), fill=(103, 232, 249))
    img.save(out_path)


def render_arch_slide(out_path: Path) -> None:
    img = _base_canvas()
    draw = ImageDraw.Draw(img)
    _draw_pill(draw, (100, 70), "HYBRID DEFENSE-IN-DEPTH ARCHITECTURE", (46, 16, 101), (196, 181, 253))
    draw.text((100, 145), "Deterministic Protocol Invariants + Gemini Contextual Intelligence", font=_load_font(46, bold=True), fill=(248, 250, 252))

    boxes = [
        (100, 290, 440, 480, (56, 189, 248), "MNO BSS (ES2+)", ["Order Channel & Origin", "Golden TCA v3.1 Baseline"]),
        (100, 560, 440, 760, (56, 189, 248), "Device LPA / eUICC", ["ES10b Hardware RoT", "ECDSA P-256 Challenge"]),
        (530, 415, 890, 635, (34, 211, 238), "SM-DP+ Firewall", ["InitiateAuthentication", "AuthenticateClient", "Holds BPP Pending Gate"]),
        (980, 260, 1410, 495, (16, 185, 129), "Deterministic Gate (<5ms)", ["SGP22-PKI / BIND / INJ-003", "TCA v3.1 DER/TLV Linter", "0% Hallucination Floor"]),
        (980, 545, 1410, 780, (167, 139, 250), "Gemini 3.5 Flash-Lite", ["JSON Schema Structured Output", "XML Prompt-Injection Fence", "Stateful Analyst Copilot"]),
        (1490, 290, 1830, 495, (16, 185, 129), "ALLOW -> Release BPP", ["Mint ES256 DPI Trust JWT", "IAL3_HARDWARE_EUID"]),
        (1490, 545, 1850, 750, (244, 63, 94), "QUARANTINE", ["Abort BPP Release (ES9+)", "Freeze EID & Alert SOC"]),
    ]
    for x1, y1, x2, y2, col, title, lines in boxes:
        draw.rounded_rectangle([x1, y1, x2, y2], radius=16, fill=(15, 23, 42), outline=col, width=3)
        draw.text((x1 + 24, y1 + 24), title, font=_load_font(26, bold=True), fill=col)
        for i, ln in enumerate(lines):
            draw.text((x1 + 24, y1 + 76 + i * 36), "• " + ln, font=_load_font(21), fill=(226, 232, 240))

    arrows = [
        ((440, 385), (530, 490), (56, 189, 248)),
        ((440, 660), (530, 560), (56, 189, 248)),
        ((890, 480), (980, 380), (16, 185, 129)),
        ((890, 570), (980, 660), (167, 139, 250)),
        ((1410, 380), (1490, 380), (16, 185, 129)),
        ((1410, 660), (1490, 660), (244, 63, 94)),
    ]
    for p1, p2, col in arrows:
        draw.line([p1, p2], fill=col, width=4)

    draw.text((100, 930), "Post-LLM Grounding + 20s Timeout Fallback + Proxy-Aware Rate Limiting (30 req/min)", font=_load_font(26), fill=(148, 163, 184))
    img.save(out_path)


def render_screenshot_frame(shot_path: Path, badge: str, title: str, subtitle: str, out_path: Path) -> None:
    img = _base_canvas()
    draw = ImageDraw.Draw(img)

    # Top browser bezel
    bx1, by1, bx2, by2 = 80, 34, 1840, 910
    draw.rounded_rectangle([bx1, by1, bx2, by2], radius=16, fill=(15, 23, 42), outline=(51, 65, 85), width=2)
    draw.rounded_rectangle([bx1, by1, bx2, by1 + 42], radius=16, fill=(30, 41, 59))
    draw.ellipse([bx1 + 18, by1 + 14, bx1 + 32, by1 + 28], fill=(244, 63, 94))
    draw.ellipse([bx1 + 40, by1 + 14, bx1 + 54, by1 + 28], fill=(245, 158, 11))
    draw.ellipse([bx1 + 62, by1 + 14, bx1 + 76, by1 + 28], fill=(16, 185, 129))
    draw.text((bx1 + 98, by1 + 10), "https://esimguard-ai.onrender.com  —  Live eSIMGuard SOC Console", font=_load_font(19), fill=(148, 163, 184))

    shot = Image.open(shot_path).convert("RGB")
    # Trim excess outer dark gutter on 1440px desktop captures so UI fills the 1080p frame
    if shot.width >= 1400:
        shot = shot.crop((140, 0, shot.width - 140, shot.height))
    target_w = bx2 - bx1 - 16
    target_h = by2 - (by1 + 46) - 10
    scale = min(target_w / shot.width, target_h / shot.height)
    new_size = (int(shot.width * scale), int(shot.height * scale))
    shot = shot.resize(new_size, Image.Resampling.LANCZOS)
    sx = bx1 + (bx2 - bx1 - shot.width) // 2
    sy = by1 + 46 + (target_h - shot.height) // 2
    img.paste(shot, (sx, sy))

    # Lower-third caption banner
    draw.rounded_rectangle([80, 928, 1840, 1044], radius=14, fill=(15, 23, 42), outline=(34, 211, 238), width=2)
    _draw_pill(draw, (104, 948), badge, (8, 51, 68), (103, 232, 249))
    draw.text((430, 944), title, font=_load_font(30, bold=True), fill=(248, 250, 252))
    draw.text((430, 988), subtitle, font=_load_font(22), fill=(148, 163, 184))
    img.save(out_path)


def render_closing_slide(out_path: Path) -> None:
    img = _base_canvas()
    draw = ImageDraw.Draw(img)
    _draw_pill(draw, (120, 140), "TRACK 03 · DIGITAL INFRASTRUCTURE", (6, 78, 59), (110, 231, 183))
    draw.text((120, 230), "eSIMGuard", font=_load_font(96, bold=True), fill=(248, 250, 252))
    draw.text((120, 355), "Turning GSMA SGP.22 & TCA v3.1 into the Verifiable Trust Rail for 2036", font=_load_font(38), fill=(103, 232, 249))

    rows = [
        ("Live Demo App:", "https://esimguard-ai.onrender.com"),
        ("GitHub Repository:", "https://github.com/sachin234s/eSIMGuard-AI"),
        ("Core Stack:", "Python 3.13 • FastAPI • ECDSA P-256 / PyJWT • Gemini 3.5 Flash-Lite • React 19"),
        ("Verified Safeguards:", "12/12 Pytest Suite • Proxy Rate Limiting • SGP22-INJ-003 Prompt-Injection Guard"),
    ]
    for i, (k, v) in enumerate(rows):
        y = 490 + i * 74
        draw.text((120, y), k, font=_load_font(28, bold=True), fill=(148, 163, 184))
        draw.text((460, y), v, font=_load_font(28), fill=(248, 250, 252))

    draw.text((120, 890), "BUILD 2036 — 11th TiE Global Summit × Hack2skill", font=_load_font(30, bold=True), fill=(196, 181, 253))
    img.save(out_path)


def _probe_duration(media_path: Path) -> float:
    out = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(media_path),
        ],
        text=True,
    ).strip()
    return float(out)


def build_video(shots: dict[str, Path]) -> None:
    manifest = json.loads(AUDIO_MANIFEST.read_text(encoding="utf-8"))
    seg_map = {s["id"]: s for s in manifest["segments"]}

    FRAMES_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    f_title = FRAMES_DIR / "scene_01_title.png"
    f_arch = FRAMES_DIR / "scene_02_arch.png"
    f_s1 = FRAMES_DIR / "scene_03_clean.png"
    f_dpi = FRAMES_DIR / "scene_04_dpi.png"
    f_s2 = FRAMES_DIR / "scene_05_simswap.png"
    f_s3_tca = FRAMES_DIR / "scene_06a_tca.png"
    f_s3_inj = FRAMES_DIR / "scene_06b_copilot_inj.png"
    f_close = FRAMES_DIR / "scene_07_close.png"

    render_title_slide(f_title)
    render_arch_slide(f_arch)
    render_screenshot_frame(
        shots["clean"],
        "SCENARIO 1 · ALLOW",
        "Clean eSIM Provisioning & Mutual PKI Verification",
        "All 6 SGP.22 steps pass (ES2+ -> ES10b -> ES9+ -> TCA-LINT -> AI-GATE -> DPI-TRUST)",
        f_s1,
    )
    render_screenshot_frame(
        shots["dpi"],
        "DPI HARDWARE TRUST",
        "ES256 Hardware-Anchored Attestation Replaces SMS OTPs",
        "IAL3_HARDWARE_EUID token verified via POST /api/v1/trust/verify (Trust Score 100/100)",
        f_dpi,
    )
    render_screenshot_frame(
        shots["sim_swap"],
        "SCENARIO 2 · QUARANTINE",
        "AI Social-Engineered SIM-Swap & VPS LPA Hijack Blocked",
        "Detects IN -> RO geo-velocity mismatch, 3 swaps/48h, & SUPPORT_OVERRIDE before BPP release",
        f_s2,
    )
    render_screenshot_frame(
        shots["rogue_tca"],
        "SCENARIO 3 · TCA v3.1",
        "Supply-Chain Rogue Profile Diff Inspector",
        "Catches SCP02 downgrade (PE-02), disabled SQN (PE-04), PLMN hijack (PE-05), Shadow Applet (PE-06)",
        f_s3_tca,
    )
    render_screenshot_frame(
        shots["injection"],
        "AI GUARDRAILS & COPILOT",
        "Active Prompt-Injection Block (SGP22-INJ-003) & Stateful SOC Copilot",
        "Deterministic guardrails force QUARANTINE on injection & refuse key-exfiltration queries",
        f_s3_inj,
    )
    render_closing_slide(f_close)

    # Pair each audio segment with visual frame(s) + 0.6s breathing pause
    timeline = [
        ("seg_01", [(f_title, 1.0)]),
        ("seg_02", [(f_arch, 1.0)]),
        ("seg_03", [(f_s1, 1.0)]),
        ("seg_04", [(f_dpi, 1.0)]),
        ("seg_05", [(f_s2, 1.0)]),
        ("seg_06", [(f_s3_tca, 0.52), (f_s3_inj, 0.48)]),
        ("seg_07", [(f_close, 1.0)]),
    ]

    clip_paths: list[Path] = []
    for seg_id, visuals in timeline:
        wav_path = Path(seg_map[seg_id]["wav"])
        wav_dur = float(seg_map[seg_id]["duration_sec"])
        total_seg_dur = wav_dur + 0.65

        # Build padded audio clip (stereo 48kHz AAC-ready)
        padded_wav = TMP_DIR / f"{seg_id}_pad.wav"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(wav_path),
                "-af",
                "apad=pad_dur=0.65,aresample=48000",
                "-ac",
                "2",
                "-t",
                f"{total_seg_dur:.3f}",
                str(padded_wav),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Build video stream for this segment
        seg_mp4 = TMP_DIR / f"{seg_id}.mp4"
        if len(visuals) == 1:
            img_path = visuals[0][0]
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-loop",
                    "1",
                    "-t",
                    f"{total_seg_dur:.3f}",
                    "-i",
                    str(img_path),
                    "-i",
                    str(padded_wav),
                    "-vf",
                    "scale=1920:1080,format=yuv420p",
                    "-r",
                    "30",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "medium",
                    "-crf",
                    "18",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "192k",
                    "-shortest",
                    str(seg_mp4),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            d1 = total_seg_dur * visuals[0][1]
            d2 = total_seg_dur - d1
            sub1 = TMP_DIR / f"{seg_id}_v1.mp4"
            sub2 = TMP_DIR / f"{seg_id}_v2.mp4"
            for sub_out, (img_p, _), sub_d in [(sub1, visuals[0], d1), (sub2, visuals[1], d2)]:
                subprocess.run(
                    [
                        "ffmpeg",
                        "-y",
                        "-loop",
                        "1",
                        "-t",
                        f"{sub_d:.3f}",
                        "-i",
                        str(img_p),
                        "-vf",
                        "scale=1920:1080,format=yuv420p",
                        "-r",
                        "30",
                        "-c:v",
                        "libx264",
                        "-preset",
                        "medium",
                        "-crf",
                        "18",
                        str(sub_out),
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            concat_vid_txt = TMP_DIR / f"{seg_id}_vlist.txt"
            concat_vid_txt.write_text(f"file '{sub1}'\nfile '{sub2}'\n", encoding="utf-8")
            vid_only = TMP_DIR / f"{seg_id}_vonly.mp4"
            subprocess.run(
                ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_vid_txt), "-c", "copy", str(vid_only)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-i",
                    str(vid_only),
                    "-i",
                    str(padded_wav),
                    "-c:v",
                    "copy",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "192k",
                    "-shortest",
                    str(seg_mp4),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        clip_paths.append(seg_mp4)
        print(f"Built segment {seg_mp4.name}: {total_seg_dur:.2f}s")

    list_file = TMP_DIR / "concat_all.txt"
    list_file.write_text("\n".join(f"file '{p}'" for p in clip_paths) + "\n", encoding="utf-8")
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(list_file),
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "18",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-movflags",
            "+faststart",
            str(OUT_VIDEO),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    final_dur = _probe_duration(OUT_VIDEO)
    size_mb = OUT_VIDEO.stat().st_size / (1024 * 1024)
    print(f"FINAL VIDEO READY: {OUT_VIDEO} ({final_dur:.2f}s, {size_mb:.2f} MB)")


if __name__ == "__main__":
    if len(sys.argv) < 6:
        print("Usage: python tools/build_demo_video.py <clean_png> <dpi_png> <simswap_png> <rogue_tca_png> <injection_png>")
        sys.exit(1)
    build_video(
        {
            "clean": Path(sys.argv[1]),
            "dpi": Path(sys.argv[2]),
            "sim_swap": Path(sys.argv[3]),
            "rogue_tca": Path(sys.argv[4]),
            "injection": Path(sys.argv[5]),
        }
    )
