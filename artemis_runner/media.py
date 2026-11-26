"""Screenshot and video helpers (ffmpeg)."""
from __future__ import annotations

import os
import shutil
import subprocess


class MediaError(Exception):
    pass


def compress_video(src: str, dst: str, max_mb: float = 14.0) -> dict:
    """webm/mp4 -> small H.264 mp4 for WhatsApp (16 MB cap). Tries stronger
    compression until it fits; raises if it cannot."""
    if not shutil.which("ffmpeg"):
        raise MediaError("ffmpeg not installed")
    if not os.path.isfile(src) or os.path.getsize(src) == 0:
        raise MediaError("no source video")
    for crf, width in ((30, 800), (34, 640), (38, 480), (42, 360)):
        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-i", src,
               "-vf", f"scale='min({width},iw)':-2", "-c:v", "libx264",
               "-preset", "veryfast", "-crf", str(crf), "-pix_fmt", "yuv420p",
               "-an", "-movflags", "+faststart", dst]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            raise MediaError(r.stderr.strip()[:300] or "ffmpeg failed")
        size = os.path.getsize(dst)
        if size <= max_mb * 1024 * 1024:
            return {"path": dst, "bytes": size, "crf": crf, "width": width}
    raise MediaError("video too large even at max compression")


def probe(path: str) -> dict:
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries",
                        "stream=codec_name,width,height:format=duration",
                        "-of", "json", path], capture_output=True, text=True, timeout=30)
    import json
    return json.loads(r.stdout or "{}")
