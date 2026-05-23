import os
import sys
import json
import csv
import hashlib
import mimetypes
import struct
import logging
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Optional, Any
from functools import lru_cache

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.json import JSON
from rich.progress import track

console = Console()
log = logging.getLogger(__name__)

@dataclass
class FileMetadata:
    path: str
    filename: str
    extension: str
    mime_type: str
    size_bytes: int
    created: Optional[str]
    modified: Optional[str]
    md5: str
    sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

def compute_hashes(path: Path, chunk: int = 1 << 20) -> tuple[str, str]:
    md5 = hashlib.md5()
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            md5.update(block)
            sha.update(block)
    return md5.hexdigest(), sha.hexdigest()

def _extract_image(path: Path) -> dict:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS

    result = {}
    with Image.open(path) as img:
        result["format"] = img.format
        result["mode"] = img.mode
        result["size"] = img.size

        raw = img._getexif()
        if not raw:
            return result

        exif = {}
        gps_raw = {}
        for tag_id, val in raw.items():
            tag = TAGS.get(tag_id, tag_id)
            if tag == "GPSInfo":
                gps_raw = {GPSTAGS.get(k, k): v for k, v in val.items()}
            else:
                try:
                    exif[tag] = str(val) if not isinstance(val, (int, float, str)) else val
                except Exception:
                    pass

        result["exif"] = exif

        if gps_raw:
            result["gps"] = _parse_gps(gps_raw)

    return result


def _parse_gps(gps: dict) -> dict:
    def to_deg(vals):
        d, m, s = (float(v) for v in vals)
        return d + m / 60 + s / 3600

    out = {}
    try:
        lat = to_deg(gps["GPSLatitude"])
        if gps.get("GPSLatitudeRef") == "S":
            lat = -lat
        lon = to_deg(gps["GPSLongitude"])
        if gps.get("GPSLongitudeRef") == "W":
            lon = -lon
        out["lat"] = round(lat, 7)
        out["lon"] = round(lon, 7)
        out["maps_url"] = f"https://maps.google.com/?q={out['lat']},{out['lon']}"
    except (KeyError, TypeError, ValueError):
        pass
    return out


def _extract_pdf(path: Path) -> dict:
    import pypdf

    result = {}
    with open(path, "rb") as f:
        reader = pypdf.PdfReader(f)
        info = reader.metadata or {}
        result["pages"] = len(reader.pages)
        result["encrypted"] = reader.is_encrypted
        result["info"] = {
            k.lstrip("/"): str(v)
            for k, v in info.items()
            if v
        }
    return result


def _extract_docx(path: Path) -> dict:
    import docx

    doc = docx.Document(path)
    cp = doc.core_properties
    return {
        "author": cp.author,
        "created": str(cp.created),
        "modified": str(cp.modified),
        "last_modified_by": cp.last_modified_by,
        "revision": cp.revision,
        "paragraphs": len(doc.paragraphs),
        "title": cp.title,
        "subject": cp.subject,
        "keywords": cp.keywords,
    }


def _extract_audio(path: Path) -> dict:
    from mutagen import File as MutagenFile

    audio = MutagenFile(path, easy=True)
    if audio is None:
        return {}
    result = {
        "duration_sec": round(audio.info.length, 2) if hasattr(audio.info, "length") else None,
        "bitrate": getattr(audio.info, "bitrate", None),
        "sample_rate": getattr(audio.info, "sample_rate", None),
        "channels": getattr(audio.info, "channels", None),
    }
    tags = {k: v[0] if isinstance(v, list) and len(v) == 1 else v
            for k, v in audio.tags.items()} if audio.tags else {}
    result["tags"] = tags
    return result


def _extract_video(path: Path) -> dict:
    import ffmpeg

    try:
        probe = ffmpeg.probe(str(path))
    except ffmpeg.Error as e:
        return {"error": e.stderr.decode(errors="replace")}

    fmt = probe.get("format", {})
    streams = probe.get("streams", [])

    video = next((s for s in streams if s.get("codec_type") == "video"), {})
    audio = next((s for s in streams if s.get("codec_type") == "audio"), {})

    return {
        "duration_sec": float(fmt.get("duration", 0)),
        "bit_rate": int(fmt.get("bit_rate", 0)),
        "format_name": fmt.get("format_name"),
        "video": {
            "codec": video.get("codec_name"),
            "width": video.get("width"),
            "height": video.get("height"),
            "fps": _parse_fps(video.get("r_frame_rate")),
        } if video else None,
        "audio": {
            "codec": audio.get("codec_name"),
            "sample_rate": audio.get("sample_rate"),
            "channels": audio.get("channels"),
        } if audio else None,
    }


def _parse_fps(r: Optional[str]) -> Optional[float]:
    if not r or "/" not in r:
        return None
    a, b = r.split("/")
    return round(int(a) / int(b), 3) if int(b) else None


def _extract_zip(path: Path) -> dict:
    import zipfile

    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        return {
            "file_count": len(infos),
            "total_compressed": sum(i.compress_size for i in infos),
            "total_uncompressed": sum(i.file_size for i in infos),
            "files": [
                {
                    "name": i.filename,
                    "size": i.file_size,
                    "compressed": i.compress_size,
                    "date_time": datetime(*i.date_time, tzinfo=timezone.utc).isoformat(),
                }
                for i in infos
            ],
        }


def _extract_pe(path: Path) -> dict:
    result = {}
    MACHINE = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "ARM64"}

    with open(path, "rb") as f:
        sig = f.read(2)
        if sig != b"MZ":
            return {"error": "not a PE file"}
        f.seek(0x3C)
        pe_offset = struct.unpack("<I", f.read(4))[0]
        f.seek(pe_offset)
        if f.read(4) != b"PE\x00\x00":
            return {"error": "PE signature missing"}
        machine, num_sections, ts = struct.unpack("<HHI", f.read(8))
        result["machine"] = MACHINE.get(machine, hex(machine))
        result["sections"] = num_sections
        result["timestamp"] = datetime.fromtimestamp(ts, timezone.utc).isoformat()

    return result


@lru_cache(maxsize=256)
def _get_extractor(ext: str, mime: str):
    images = {".jpg", ".jpeg", ".png", ".tiff", ".tif", ".webp", ".heic"}
    audio  = {".mp3", ".flac", ".ogg", ".wav", ".aac", ".m4a", ".opus"}
    video  = {".mp4", ".mkv", ".avi", ".mov", ".webm", ".flv", ".wmv"}

    if ext in images:         return _extract_image
    if ext == ".pdf":         return _extract_pdf
    if ext in (".docx",):     return _extract_docx
    if ext in audio:          return _extract_audio
    if ext in video:          return _extract_video
    if ext in (".zip", ".docx", ".xlsx", ".pptx"):
                              return _extract_zip
    if ext in (".exe", ".dll"):
                              return _extract_pe
    return None

def analyze_file(path: str | Path) -> FileMetadata:
    p = Path(path).resolve()
    stat = p.stat()
    ext = p.suffix.lower()
    mime, _ = mimetypes.guess_type(str(p))
    mime = mime or "application/octet-stream"

    md5, sha256 = compute_hashes(p)

    meta = FileMetadata(
        path=str(p),
        filename=p.name,
        extension=ext,
        mime_type=mime,
        size_bytes=stat.st_size,
        created=datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat(),
        modified=datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
        md5=md5,
        sha256=sha256,
    )

    extractor = _get_extractor(ext, mime)
    if extractor:
        try:
            meta.metadata = extractor(p)
        except Exception as e:
            meta.errors.append(f"{type(e).__name__}: {e}")
            log.warning("extractor failed for %s: %s", p, e)

    return meta


def analyze_dir(root: str | Path, workers: int = os.cpu_count()) -> list[FileMetadata]:
    files = [p for p in Path(root).rglob("*") if p.is_file()]
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(analyze_file, f): f for f in files}
        for fut in track(as_completed(futures), total=len(futures), description="[cyan]Analyzing files"):
            try:
                results.append(fut.result())
            except Exception as e:
                log.error("failed %s: %s", futures[fut], e)
    return results

def to_json(results: list[FileMetadata], out: str = "report.json") -> None:
    with open(out, "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results], f, ensure_ascii=False, indent=2)


def to_csv(results: list[FileMetadata], out: str = "report.csv") -> None:
    rows = []
    for r in results:
        row = asdict(r)
        row["metadata"] = json.dumps(row["metadata"], ensure_ascii=False)
        row["errors"]   = "; ".join(row["errors"])
        rows.append(row)

    if not rows:
        return
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def _format_bytes(b: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} TB"


def _print_metadata(meta: FileMetadata):
    table = Table(title=f"[bold cyan]{meta.filename}[/bold cyan]", show_header=False, border_style="blue")
    table.add_row("[yellow]Path[/yellow]", f"[dim]{meta.path}[/dim]")
    table.add_row("[yellow]Type[/yellow]", f"[magenta]{meta.mime_type}[/magenta]")
    table.add_row("[yellow]Size[/yellow]", f"[green]{_format_bytes(meta.size_bytes)}[/green]")
    table.add_row("[yellow]Modified[/yellow]", f"[blue]{meta.modified.split('T')[0]} {meta.modified.split('T')[1][:8]}[/blue]")
    table.add_row("[yellow]MD5[/yellow]", f"[dim]{meta.md5}[/dim]")
    table.add_row("[yellow]SHA256[/yellow]", f"[dim]{meta.sha256}[/dim]")
    
    console.print(table)
    
    if meta.metadata:
        console.print(Panel(
            JSON.from_data(meta.metadata),
            title="[bold green]Metadata[/bold green]",
            border_style="green"
        ))
    
    if meta.errors:
        for err in meta.errors:
            console.print(f"[red]ERROR: {err}[/red]")
    
    console.print()


def _print_directory_report(results: list[FileMetadata]):
    table = Table(title="[bold]Metadata Report[/bold]", show_lines=True, border_style="cyan")
    table.add_column("Filename", style="cyan", no_wrap=False)
    table.add_column("Type", style="magenta")
    table.add_column("Size", style="green", justify="right")
    table.add_column("Modified", style="blue")
    table.add_column("SHA256", style="dim")
    
    for r in results:
        table.add_row(
            r.filename,
            r.mime_type.split("/")[-1],
            _format_bytes(r.size_bytes),
            r.modified.split("T")[0],
            r.sha256[:16] + "..."
        )
    
    console.print(table)
    console.print(f"\n[bold green]Total files: {len(results)}[/bold green]")


def _build_parser():
    import argparse
    p = argparse.ArgumentParser(description="metadata analyzer")
    p.add_argument("target", help="file or directory")
    p.add_argument("--format", choices=["json", "csv", "print"], default="print")
    p.add_argument("--out", default=None, help="output filename")
    p.add_argument("--workers", type=int, default=os.cpu_count())
    p.add_argument("--verbose", action="store_true")
    return p


def main():
    args = _build_parser().parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(message)s",
    )

    target = Path(args.target)
    if not target.exists():
        console.print(f"[red]ERROR: not found: {target}[/red]")
        sys.exit(1)

    results = analyze_dir(target, args.workers) if target.is_dir() else [analyze_file(target)]

    if args.format == "json":
        out = args.out or "report.json"
        to_json(results, out)
        console.print(f"[green]SUCCESS: saved {out}[/green]")
        
    elif args.format == "csv":
        out = args.out or "report.csv"
        to_csv(results, out)
        console.print(f"[green]SUCCESS: saved {out}[/green]")
        
    else:
        if target.is_dir():
            _print_directory_report(results)
        else:
            _print_metadata(results[0])


if __name__ == "__main__":
    main()