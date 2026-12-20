from __future__ import annotations

import argparse
import base64
import os
import re
import struct
import subprocess
import shutil
import sys
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
from pathlib import Path
from typing import Callable, List, Optional, Tuple
import logging
from logging.handlers import RotatingFileHandler
import json  # Added for parsing ffprobe JSON output
import zipfile
import tempfile
import urllib.request

# =============================================================================
# 0.  FFmpeg resolver
# =============================================================================
_FFMPEG = "ffmpeg"
_FFPROBE = "ffprobe"


# Logging setup function
def _setup_logging():
    log_file_name = "app_converter.log"
    try:
        if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
            log_file_path = Path(sys.executable).parent / log_file_name
        else:
            log_file_path = Path(__file__).resolve().parent / log_file_name
    except Exception:  # Fallback if path resolution fails for some reason
        log_file_path = Path(log_file_name)

    file_handler = RotatingFileHandler(
        str(log_file_path), maxBytes=1_000_000, backupCount=2, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s - %(levelname)s - %(module)s - %(funcName)s - %(lineno)d - %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[file_handler])

    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.WARNING)
    formatter = logging.Formatter('%(levelname)s: %(message)s')
    console_handler.setFormatter(formatter)
    logging.getLogger().addHandler(console_handler)

    logging.info("Application logging initialized.")
    logging.info(f"Initial FFmpeg path: {_FFMPEG}, FFprobe path: {_FFPROBE}")



def _download_ffmpeg_windows(dest_bin_dir: Path) -> Tuple[Optional[Path], Optional[Path]]:
    """Download a known-good FFmpeg build on Windows into dest_bin_dir.

    This keeps the project portable (no global install required).
    """
    try:
        dest_bin_dir.mkdir(parents=True, exist_ok=True)
        ffmpeg_exe = dest_bin_dir / "ffmpeg.exe"
        ffprobe_exe = dest_bin_dir / "ffprobe.exe"
        if ffmpeg_exe.exists() and ffprobe_exe.exists():
            return ffmpeg_exe, ffprobe_exe

        url = "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip"
        logging.warning(f"FFmpeg not found. Attempting auto-download: {url}")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            zip_path = td_path / "ffmpeg.zip"
            urllib.request.urlretrieve(url, zip_path)  # nosec - expected download
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(td_path)

            # Find extracted ffmpeg*/bin
            bin_dir: Optional[Path] = None
            for p in td_path.iterdir():
                if p.is_dir() and p.name.lower().startswith("ffmpeg"):
                    cand = p / "bin"
                    if (cand / "ffmpeg.exe").is_file() and (cand / "ffprobe.exe").is_file():
                        bin_dir = cand
                        break
            if not bin_dir:
                logging.error("Auto-download succeeded but could not locate ffmpeg.exe/ffprobe.exe inside the zip.")
                return None, None

            shutil.copy2(bin_dir / "ffmpeg.exe", ffmpeg_exe)
            shutil.copy2(bin_dir / "ffprobe.exe", ffprobe_exe)

        logging.warning(f"Auto-downloaded FFmpeg into: {dest_bin_dir}")
        return ffmpeg_exe, ffprobe_exe
    except Exception as e:
        logging.warning(f"Auto-download failed: {e}")
        return None, None


_OVERLAY_MAGIC = b"AC432PAYLOAD"


def _read_embedded_payload() -> Optional[bytes]:
    """Read the FFmpeg zip appended after the PyInstaller archive (overlay).

    Disk layout: <PyInstaller EXE><zip bytes><magic><u64 zip length>. Appending
    data after the archive leaves the bootloader untouched, unlike Win32
    resource updates, which corrupt the executable.
    """
    if not getattr(sys, 'frozen', False):
        return None
    try:
        exe = Path(sys.executable)
        size = exe.stat().st_size
        with open(exe, "rb") as f:
            f.seek(-8, 2)  # last 8 bytes: u64 zip length
            tail = f.read(8)
            if len(tail) < 8:
                return None
            zip_len = int.from_bytes(tail, "little")
            f.seek(-8 - len(_OVERLAY_MAGIC), 2)
            if f.read(len(_OVERLAY_MAGIC)) != _OVERLAY_MAGIC:
                return None
            if zip_len <= 0 or zip_len > size:
                return None
            f.seek(-8 - len(_OVERLAY_MAGIC) - zip_len, 2)
            return f.read(zip_len)
    except Exception as e:
        logging.debug(f"Could not read embedded payload: {e}")
        return None


def _ensure_cached_ffmpeg() -> Tuple[Optional[Path], Optional[Path]]:
    """One-time extraction of the embedded FFmpeg payload into a local cache.

    The fast single-EXE layout stores ffmpeg.exe/ffprobe.exe as a compressed
    zip resource inside the executable; they are unpacked once into
    %LOCALAPPDATA% and reused from there, so the heavy payload never slows
    down application startup again.
    """
    if os.name != "nt":
        return None, None
    cache_bin = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "AudioConverter432" / "bin"
    ffmpeg_exe = cache_bin / "ffmpeg.exe"
    ffprobe_exe = cache_bin / "ffprobe.exe"
    marker = cache_bin / "payload.txt"

    payload = _read_embedded_payload()
    if payload is None:
        return None, None

    # Re-extract when the payload version changes (size fingerprint).
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            def _read_entry(want: str) -> Optional[bytes]:
                for n in zf.namelist():
                    if Path(n).name.lower() == want:
                        return zf.read(n)
                return None

            ff_data = _read_entry("ffmpeg.exe")
            fp_data = _read_entry("ffprobe.exe")
            if not ff_data or not fp_data:
                logging.error("Embedded FFmpeg payload is missing ffmpeg.exe/ffprobe.exe.")
                return None, None

            expected = f"{len(ff_data)}:{len(fp_data)}"
            if ffmpeg_exe.is_file() and ffprobe_exe.is_file() and \
                    marker.is_file() and marker.read_text(encoding="utf-8") == expected:
                return ffmpeg_exe, ffprobe_exe  # cache already up to date

            cache_bin.mkdir(parents=True, exist_ok=True)
            ffmpeg_exe.write_bytes(ff_data)
            ffprobe_exe.write_bytes(fp_data)
            marker.write_text(expected, encoding="utf-8")
        logging.info(f"Extracted embedded FFmpeg payload into cache: {cache_bin}")
        return ffmpeg_exe, ffprobe_exe
    except Exception as e:
        logging.warning(f"Could not extract embedded FFmpeg payload: {e}")
        return None, None


def _resolve_ffmpeg(ffmpeg_arg: Optional[Path | str]) -> None:
    global _FFMPEG, _FFPROBE
    logging.info(f"Attempting to resolve FFmpeg. Argument provided: {ffmpeg_arg}")

    ffmpeg_exe_name = "ffmpeg.exe" if os.name == "nt" else "ffmpeg"
    ffprobe_exe_name = "ffprobe.exe" if os.name == "nt" else "ffprobe"

    resolved_ffmpeg_path: Optional[str] = None
    resolved_ffprobe_path: Optional[str] = None
    source_of_resolution = "default"

    if ffmpeg_arg:
        logging.info(f"Checking --ffmpeg argument: {ffmpeg_arg}")
        p_arg = Path(ffmpeg_arg).expanduser().resolve()
        temp_ffmpeg: Optional[Path] = None
        temp_ffprobe: Optional[Path] = None

        if p_arg.is_file():
            temp_ffmpeg = p_arg
            temp_ffprobe = p_arg.with_name(
                ffprobe_exe_name.split('.')[0] + p_arg.suffix)
            logging.info(f"Argument is a file. ffmpeg: {temp_ffmpeg}, ffprobe guess: {temp_ffprobe}")
        elif p_arg.is_dir():
            temp_ffmpeg = p_arg / ffmpeg_exe_name
            temp_ffprobe = p_arg / ffprobe_exe_name
            logging.info(f"Argument is a directory. ffmpeg: {temp_ffmpeg}, ffprobe: {temp_ffprobe}")

        if temp_ffmpeg and temp_ffmpeg.is_file() and \
                temp_ffprobe and temp_ffprobe.is_file():
            resolved_ffmpeg_path = str(temp_ffmpeg.resolve())
            resolved_ffprobe_path = str(temp_ffprobe.resolve())
            source_of_resolution = f"argument '{ffmpeg_arg}'"
            logging.info(f"Resolved from argument: ffmpeg='{resolved_ffmpeg_path}', ffprobe='{resolved_ffprobe_path}'")
        else:
            logging.warning(f"Could not resolve ffmpeg/ffprobe from argument path: {ffmpeg_arg}")

    if not resolved_ffmpeg_path:
        logging.info("Checking System PATH for ffmpeg/ffprobe.")
        path_ffmpeg = shutil.which(ffmpeg_exe_name)
        path_ffprobe = shutil.which(ffprobe_exe_name)
        if path_ffmpeg and path_ffprobe:
            resolved_ffmpeg_path = path_ffmpeg
            resolved_ffprobe_path = path_ffprobe
            source_of_resolution = "System PATH"
            logging.info(
                f"Resolved from System PATH: ffmpeg='{resolved_ffmpeg_path}', ffprobe='{resolved_ffprobe_path}'")
        else:
            logging.info("Not found in System PATH.")

    if not resolved_ffmpeg_path:
        logging.info("Checking bundled layouts for ffmpeg/ffprobe.")
        source_of_resolution = "bundled files"

        # Determine one or more roots to search for bundled/portable FFmpeg.
        # - Script mode: directory of main.py
        # - Frozen mode: both the unpacked bundle dir and the EXE directory
        if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
            bundle_root = Path(sys._MEIPASS)
            exe_root = Path(sys.executable).resolve().parent
            search_roots = [bundle_root, exe_root]
            logging.info(f"Application is frozen. bundle_root={bundle_root}, exe_root={exe_root}")
        else:
            try:
                script_root = Path(__file__).resolve().parent
            except NameError:  # if __file__ is not defined (e.g. interactive session)
                script_root = Path.cwd()
                logging.warning(f"__file__ not defined, using current working directory for bundled search: {script_root}")
            search_roots = [script_root]

        # 1) Prefer project-local portable FFmpeg if present: ./vendors/ffmpeg/bin/{ffmpeg,ffprobe}.exe
        for root in search_roots:
            vendors_bin = root / "vendors" / "ffmpeg" / "bin"
            vend_ffmpeg = vendors_bin / ffmpeg_exe_name
            vend_ffprobe = vendors_bin / ffprobe_exe_name
            logging.info(f"Checking vendors FFmpeg under: {vendors_bin}")
            if vend_ffmpeg.is_file() and vend_ffprobe.is_file():
                resolved_ffmpeg_path = str(vend_ffmpeg.resolve())
                resolved_ffprobe_path = str(vend_ffprobe.resolve())
                logging.info(f"Resolved from vendors/ffmpeg/bin under: {root}")
                break

        # 2) Check next to script/executable root(s): ./ffmpeg(.exe), ./ffprobe(.exe)
        # (fast layout: small EXE with the two binaries sitting beside it)
        if not resolved_ffmpeg_path:
            for root in search_roots:
                script_dir_ffmpeg = root / ffmpeg_exe_name
                script_dir_ffprobe = root / ffprobe_exe_name
                logging.info(f"Checking next to root: ffmpeg='{script_dir_ffmpeg}', ffprobe='{script_dir_ffprobe}'")
                if script_dir_ffmpeg.is_file() and script_dir_ffprobe.is_file():
                    resolved_ffmpeg_path = str(script_dir_ffmpeg.resolve())
                    resolved_ffprobe_path = str(script_dir_ffprobe.resolve())
                    logging.info(f"Resolved from root directory: {root}")
                    break

        # 3) Check subdirectories named ffmpeg*: ./ffmpeg-xyz/bin/ffmpeg(.exe)
        if not resolved_ffmpeg_path:
            logging.info("Checking 'ffmpeg*' subdirectories for ffmpeg/ffprobe.")
            for root in search_roots:
                try:
                    for item in root.iterdir():
                        if item.is_dir() and item.name.lower().startswith("ffmpeg"):
                            bin_dir_ffmpeg = item / "bin" / ffmpeg_exe_name
                            bin_dir_ffprobe = item / "bin" / ffprobe_exe_name
                            root_dir_ffmpeg = item / ffmpeg_exe_name
                            root_dir_ffprobe = item / ffprobe_exe_name

                            if bin_dir_ffmpeg.is_file() and bin_dir_ffprobe.is_file():
                                resolved_ffmpeg_path = str(bin_dir_ffmpeg.resolve())
                                resolved_ffprobe_path = str(bin_dir_ffprobe.resolve())
                                logging.info(f"Resolved from subdirectory bin: {item}")
                                break
                            if root_dir_ffmpeg.is_file() and root_dir_ffprobe.is_file():
                                resolved_ffmpeg_path = str(root_dir_ffmpeg.resolve())
                                resolved_ffprobe_path = str(root_dir_ffprobe.resolve())
                                logging.info(f"Resolved from subdirectory root: {item}")
                                break
                    if resolved_ffmpeg_path:
                        break
                except Exception as e:
                    logging.info(f"Skipping subdir scan under {root}: {e}")

        # 4) Single-EXE fast layout: payload embedded as a compressed resource,
        #    extracted once into a local cache on first run.
        if not resolved_ffmpeg_path and getattr(sys, 'frozen', False):
            logging.info("Checking embedded FFmpeg payload cache.")
            c_ffmpeg, c_ffprobe = _ensure_cached_ffmpeg()
            if c_ffmpeg and c_ffprobe:
                resolved_ffmpeg_path = str(c_ffmpeg)
                resolved_ffprobe_path = str(c_ffprobe)
                logging.info("Resolved from embedded FFmpeg payload cache.")

        # 5) Last resort on Windows: auto-download into a writable vendors folder.
        if not resolved_ffmpeg_path and os.name == "nt":
            dest_root = search_roots[-1]  # prefer EXE dir when frozen, else script dir
            vendors_bin = dest_root / "vendors" / "ffmpeg" / "bin"
            dl_ffmpeg, dl_ffprobe = _download_ffmpeg_windows(vendors_bin)
            if dl_ffmpeg and dl_ffprobe and dl_ffmpeg.is_file() and dl_ffprobe.is_file():
                resolved_ffmpeg_path = str(dl_ffmpeg.resolve())
                resolved_ffprobe_path = str(dl_ffprobe.resolve())
                logging.info(f"Resolved after auto-download into: {vendors_bin}")

    if resolved_ffmpeg_path and resolved_ffprobe_path:
        _FFMPEG = resolved_ffmpeg_path
        _FFPROBE = resolved_ffprobe_path
        logging.info(f"FFmpeg resolved to: {_FFMPEG}")
        logging.info(f"FFprobe resolved to: {_FFPROBE}")
    else:
        logging.warning(f"Could not resolve ffmpeg/ffprobe using any method. Using defaults: {_FFMPEG}, {_FFPROBE}")

    final_ffmpeg_executable = shutil.which(_FFMPEG)
    if not final_ffmpeg_executable:
        search_locations_tried = [
            f"  - Argument --ffmpeg: {ffmpeg_arg if ffmpeg_arg else 'not provided (or path invalid)'}",
            f"  - System PATH for '{ffmpeg_exe_name}'",
            f"  - Next to script: {Path(__file__).resolve().parent / ffmpeg_exe_name if '__file__' in globals() else 'N/A (interactive?)'}",
            "  - In 'ffmpeg*' subdirectories (e.g., ./ffmpeg-xyz/ffmpeg.exe or ./ffmpeg-xyz/bin/ffmpeg.exe)",
        ]
        error_message = (
                f"FFmpeg ('{_FFMPEG}') not found or not executable. Last attempt based on: {source_of_resolution}.\n"
                "Search locations checked (in order):\n" +
                "\n".join(search_locations_tried) +
                "\n\nPlease ensure ffmpeg is installed, accessible via PATH, bundled correctly, or specified via --ffmpeg."
        )
        logging.critical(error_message)
        sys.exit(1)
    _FFMPEG = final_ffmpeg_executable
    logging.info(f"Final verified FFmpeg executable: {_FFMPEG}")

    final_ffprobe_executable = shutil.which(_FFPROBE)
    if not final_ffprobe_executable:
        search_locations_tried = [
            f"  - Argument --ffmpeg (for ffprobe near ffmpeg): {ffmpeg_arg if ffmpeg_arg else 'not provided (or path invalid)'}",
            f"  - System PATH for '{ffprobe_exe_name}'",
            f"  - Next to script: {Path(__file__).resolve().parent / ffprobe_exe_name if '__file__' in globals() else 'N/A (interactive?)'}",
            "  - In 'ffmpeg*' subdirectories (e.g., ./ffmpeg-xyz/ffprobe.exe or ./ffmpeg-xyz/bin/ffprobe.exe)",
        ]
        error_message = (
                f"ffprobe ('{_FFPROBE}') not found or not executable. Last attempt based on: {source_of_resolution}.\n"
                "Search locations checked (in order):\n" +
                "\n".join(search_locations_tried) +
                "\n\nPlease ensure ffprobe is installed (usually with ffmpeg), accessible via PATH, bundled correctly, or specified via --ffmpeg."
        )
        logging.critical(error_message)
        sys.exit(1)
    _FFPROBE = final_ffprobe_executable
    logging.info(f"Final verified FFprobe executable: {_FFPROBE}")


# =============================================================================
# 1.  Helpers – codecs, sanitised stderr, file operations
# =============================================================================

_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_PROCS: set[subprocess.Popen] = set()


def _terminate_active_processes() -> None:
    """Terminate any running FFmpeg/FFprobe child processes immediately (for Cancel / window close)."""
    with _ACTIVE_PROCS_LOCK:
        procs = list(_ACTIVE_PROCS)
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            pass
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.wait(timeout=0.3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


class PopenResult:
    """A class to mimic subprocess.CompletedProcess for Popen."""

    def __init__(self, args: List[str], returncode: int, stdout: Optional[bytes | str], stderr: Optional[bytes | str]):
        self.args = args
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _popen_run(cmd: List[str], capture_output: bool = False, text: bool = False, check: bool = False,
               errors: Optional[str] = None, cancel_event: Optional[threading.Event] = None, **kwargs) -> PopenResult:
    """
    Runs a command using subprocess.Popen, mimicking subprocess.run,
    with CREATE_NO_WINDOW on Windows and active-process tracking for immediate cancellation.
    """
    creationflags = 0
    if os.name == 'nt':
        creationflags = subprocess.CREATE_NO_WINDOW

    cmd_str = [str(c) for c in cmd]  # Ensure all command parts are strings

    if cancel_event is not None and cancel_event.is_set():
        return PopenResult(args=cmd_str, returncode=1,
                           stdout='' if text else b'', stderr='Cancelled' if text else b'Cancelled')

    # Popen's 'errors'/'encoding' arguments are only used if text=True.
    # FFmpeg/FFprobe always emit UTF-8; forcing UTF-8 avoids cp1251/ANSI mojibake in frozen Windows builds.
    popen_errors = errors if text else None
    if text:
        kwargs.setdefault("encoding", "utf-8")

    process: Optional[subprocess.Popen] = None
    try:
        process = subprocess.Popen(
            cmd_str,
            stdout=subprocess.PIPE if capture_output else None,
            stderr=subprocess.PIPE if capture_output else None,
            text=text,
            errors=popen_errors,
            creationflags=creationflags,
            **kwargs
        )
        with _ACTIVE_PROCS_LOCK:
            _ACTIVE_PROCS.add(process)
        if cancel_event is not None and cancel_event.is_set():
            try:
                process.terminate()
            except Exception:
                pass
        stdout, stderr = process.communicate()
        returncode = process.returncode
    except FileNotFoundError as e:
        # Mimic FileNotFoundError behavior of subprocess.run if executable not found
        logging.error(f"Error running command {' '.join(cmd_str)}: {e}", exc_info=True)
        err_msg = f"Executable not found: {cmd_str[0]}"
        return PopenResult(args=cmd_str, returncode=e.errno if hasattr(e, 'errno') else 1,
                           stdout=b'' if not text else '', stderr=err_msg.encode() if not text else err_msg)
    except Exception as e:  # Catch other Popen-related errors
        logging.error(f"Unexpected error running command {' '.join(cmd_str)}: {e}", exc_info=True)
        err_msg = str(e)
        return PopenResult(args=cmd_str, returncode=1, stdout=b'' if not text else '',
                           stderr=err_msg.encode() if not text else err_msg)
    finally:
        if process is not None:
            with _ACTIVE_PROCS_LOCK:
                _ACTIVE_PROCS.discard(process)

    if check and returncode != 0:
        raise subprocess.CalledProcessError(returncode, cmd_str, output=stdout, stderr=stderr)

    return PopenResult(args=cmd_str, returncode=returncode, stdout=stdout, stderr=stderr)


# Backwards-compatible list of common media extensions.
# NOTE: We *do not* rely solely on extensions anymore; we also probe files with ffprobe.
KNOWN_MEDIA_EXTS = {
    # Common audio
    ".wav", ".flac", ".mp3", ".m4a", ".aac", ".wma", ".ogg", ".opus",
    ".aif", ".aiff", ".aifc", ".caf", ".amr", ".au", ".snd",
    ".mp1", ".mp2", ".mp4", ".m4b", ".m4v", ".3gp", ".3g2",
    ".ac3", ".dts",
    ".ape", ".wv", ".tta",
    # Common video containers that may contain audio-only content or music videos
    ".mkv", ".webm", ".mov", ".avi", ".ts", ".m2ts",
    # Ogg family variants
    ".oga", ".ogv",
    # Matroska audio
    ".mka",
}

# Extensions we can *output* to while keeping the same container/extension.
# For other inputs, we default output to .mp3 for maximum compatibility.
OUTPUT_EXTS = {
    ".mp3", ".m4a", ".m4b", ".aac", ".flac", ".wav", ".wma",
    ".ogg", ".oga", ".opus", ".aif", ".aiff", ".mka", ".wv",
}

# Audio-only containers where single-frame image streams are cover art, not video.
AUDIO_ONLY_EXTS = {
    ".mp3", ".m4a", ".m4b", ".aac", ".flac", ".wav", ".wma",
    ".ogg", ".oga", ".opus", ".aif", ".aiff", ".aifc", ".mka",
    ".wv", ".ape", ".tta", ".amr", ".au", ".snd", ".caf",
    ".mp1", ".mp2", ".ac3", ".dts",
}

# Extensions where video streams are valid/expected in the container.
VIDEO_CONTAINER_EXTS = {
    ".mkv", ".mp4", ".m4v", ".mov", ".webm", ".avi", ".ts", ".m2ts", ".mts",
    ".mpg", ".mpeg", ".mpe", ".m2v", ".vob", ".wmv", ".asf", ".flv", ".f4v",
    ".3gp", ".3g2", ".ogv",
}

# A small ignore list so we don't ffprobe obvious non-media files in large folders.
IGNORE_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff",
    ".txt", ".md", ".pdf", ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx", ".csv",
    ".json", ".xml", ".html", ".htm", ".css", ".js", ".py", ".ini", ".log",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso",
    ".exe", ".dll",
    ".bak",
}



def _choose_output_ext(input_ext: str, has_real_video: bool) -> str:
    """Decide output extension.

    - If the source has real video, keep the container extension (so we can copy the video stream).
    - If the input is a supported audio format, keep it — outputs stay in the
      same format as the original (e.g. .wma stays .wma).
    - Exotic formats FFmpeg cannot encode default to .mp3 for broad compatibility.
    """
    in_ext = (input_ext or "").lower()
    if has_real_video:
        return in_ext or ".mp4"
    if in_ext in OUTPUT_EXTS:
        return in_ext
    return ".mp3"

_FFMPEG_IGNORE_LINES = re.compile(
    r"^(ffmpeg version\b|"
    r"built with\b|"
    r"configuration:|"
    r"libav\w+\s+.*?\s+/\s+.*|"
    r"\s*--(?:[a-zA-Z0-9_-]+=.*|[\w-]+)|"
    r"Incorrect BOM value|"
    r"Error reading comment frame, skipped)"
)


def _clean_ffmpeg_err(raw: bytes) -> str:
    lines = raw.decode(errors="ignore").splitlines()
    meaningful_lines = [ln for ln in lines if not _FFMPEG_IGNORE_LINES.match(ln)]
    return "\n".join(meaningful_lines[-15:]) if meaningful_lines else "(no ffmpeg stderr captured)"


def _short_error(err: object, limit: int = 200) -> str:
    """One-line, shortened error text for summary dialogs; the log keeps the full detail."""
    text = " ".join((str(err) if err is not None else "unknown error").split())
    if len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    return text


def _unique_backup_path(p: Path) -> Path:
    """Return a non-existing backup path like 'file.ext.bak', 'file.ext.bak1', ..."""
    base = p.with_name(p.name + ".bak")
    if not base.exists():
        return base
    for i in range(1, 1000):
        cand = p.with_name(p.name + f".bak{i}")
        if not cand.exists():
            return cand
    raise RuntimeError(f"Too many backups already exist for: {p}")


def _has_existing_backup(p: Path) -> bool:
    """True if a backup from a previous 'replace originals' run already exists."""
    return p.with_name(p.name + ".bak").exists()


_ALREADY_CONVERTED_RE = re.compile(r"(_432|_432hz|_432_hz)$", re.IGNORECASE)


def _looks_already_converted(p: Path) -> bool:
    """True when the file is itself an output of this converter.

    Converting it again would lower the pitch a second time, so the app must
    refuse. Covers output naming (name_432.mp3), replace-mode results (a .bak
    sibling exists) and any case spelling.
    """
    try:
        return bool(_ALREADY_CONVERTED_RE.search(p.stem)) or _has_existing_backup(p)
    except Exception:
        return False


def _replace_original_with_backup(original: Path, new_file: Path) -> None:
    """Atomically replace 'original' with 'new_file', keeping a .bak copy of the original."""
    backup = _unique_backup_path(original)
    try:
        os.replace(str(original), str(backup))
        os.replace(str(new_file), str(original))
    except Exception:
        # Best-effort rollback: if original is missing but backup exists, restore it.
        try:
            if not original.exists() and backup.exists():
                os.replace(str(backup), str(original))
        except Exception:
            pass
        raise



HQ_CODEC: dict[str, List[str]] = {
    # LAME -compression_level 3 (-q 3) is LAME's official high-quality default: ~5x faster than -q 0 with equal/better SNR.
    ".mp3": ["-c:a", "libmp3lame", "-b:a", "320k", "-compression_level", "3"],
    ".m4a": ["-c:a", "aac", "-b:a", "512k", "-movflags", "+faststart"],
    ".m4b": ["-c:a", "aac", "-b:a", "512k", "-movflags", "+faststart"],
    ".aac": ["-c:a", "aac", "-b:a", "512k"],
    # FLAC level 5 is the standard default: 100% bit-exact lossless and noticeably faster than level 8.
    ".flac": ["-c:a", "flac", "-compression_level", "5"],
    ".wav": ["-c:a", "pcm_s24le"],
    ".aif": ["-c:a", "pcm_s24be"],
    ".aiff": ["-c:a", "pcm_s24be"],
    ".aifc": ["-c:a", "pcm_s24be"],
    ".wv": ["-c:a", "wavpack"],
    ".wma": ["-c:a", "wmav2", "-b:a", "256k"],
    ".ogg": ["-c:a", "libvorbis", "-q:a", "6"],
    ".oga": ["-c:a", "libvorbis", "-q:a", "6"],
    ".opus": ["-c:a", "libopus", "-b:a", "192k"],
    ".mka": ["-c:a", "aac", "-b:a", "256k"],

    # Video containers (video/subs copied; audio re-encoded to a sensible lossy
    # codec — omit +faststart on video MP4/MOV to avoid rewriting multi-GB movie files twice).
    ".mkv": ["-c:a", "aac", "-b:a", "320k"],
    ".mp4": ["-c:a", "aac", "-b:a", "320k"],
    ".m4v": ["-c:a", "aac", "-b:a", "320k"],
    ".mov": ["-c:a", "aac", "-b:a", "320k"],
    ".webm": ["-c:a", "libopus", "-b:a", "192k"],
    ".avi": ["-c:a", "aac", "-b:a", "256k"],
    ".ts": ["-c:a", "aac", "-b:a", "320k"],
    ".m2ts": ["-c:a", "aac", "-b:a", "320k"],
    ".mts": ["-c:a", "aac", "-b:a", "320k"],
    ".mpg": ["-c:a", "aac", "-b:a", "256k"],
    ".mpeg": ["-c:a", "aac", "-b:a", "256k"],
    ".wmv": ["-c:a", "wmav2", "-b:a", "256k"],
}

SAFE_CODEC: dict[str, List[str]] = {
    ".mp3": ["-c:a", "libmp3lame", "-b:a", "320k"],
    ".m4a": ["-c:a", "aac", "-b:a", "256k", "-movflags", "+faststart"],
    ".m4b": ["-c:a", "aac", "-b:a", "256k", "-movflags", "+faststart"],
    ".aac": ["-c:a", "aac", "-b:a", "256k"],
    ".flac": ["-c:a", "flac"],
    ".wav": ["-c:a", "pcm_s16le"],
    ".aif": ["-c:a", "pcm_s16be"],
    ".aiff": ["-c:a", "pcm_s16be"],
    ".aifc": ["-c:a", "pcm_s16be"],
    ".wv": ["-c:a", "wavpack"],
    ".wma": ["-c:a", "wmav2", "-b:a", "192k"],
    ".ogg": ["-c:a", "libvorbis", "-q:a", "4"],
    ".oga": ["-c:a", "libvorbis", "-q:a", "4"],
    ".opus": ["-c:a", "libopus", "-b:a", "128k"],
    ".mka": ["-c:a", "aac", "-b:a", "256k"],

    # Video containers (safer bitrate, video/subs copied)
    ".mkv": ["-c:a", "aac", "-b:a", "256k"],
    ".mp4": ["-c:a", "aac", "-b:a", "256k"],
    ".m4v": ["-c:a", "aac", "-b:a", "256k"],
    ".mov": ["-c:a", "aac", "-b:a", "256k"],
    ".webm": ["-c:a", "libopus", "-b:a", "128k"],
    ".avi": ["-c:a", "aac", "-b:a", "256k"],
    ".ts": ["-c:a", "aac", "-b:a", "256k"],
    ".m2ts": ["-c:a", "aac", "-b:a", "256k"],
    ".mts": ["-c:a", "aac", "-b:a", "256k"],
    ".mpg": ["-c:a", "aac", "-b:a", "256k"],
    ".mpeg": ["-c:a", "aac", "-b:a", "256k"],
    ".wmv": ["-c:a", "wmav2", "-b:a", "192k"],
}


def _codec_for_ext(ext: str, safe: bool = False) -> List[str]:
    ext = ext.lower()
    default_codec = ["-c:a", "aac", "-b:a", "256k"]
    if ext in {".flac", ".wav", ".aif", ".aiff", ".aifc", ".wv"}:  # Lossless fallback
        default_codec = SAFE_CODEC.get(ext, ["-c:a", "copy"])  # Should ideally not happen if ext is supported

    return list((SAFE_CODEC if safe else HQ_CODEC).get(ext, default_codec))


def _pcm_codec_for_source(ext: str, primary_audio: Optional[dict]) -> List[str]:
    """Match source PCM bit depth for WAV/AIFF to avoid bloating 16-bit audio by +50%."""
    ext_l = ext.lower()
    be = ext_l != ".wav"
    if primary_audio:
        cname = (primary_audio.get("codec_name") or "").lower()
        sfmt = (primary_audio.get("sample_fmt") or "").lower()
        bits = int(primary_audio.get("bits_per_raw_sample") or 0)
        if cname.startswith("pcm_f64") or sfmt in ("dbl", "dblp"):
            return ["-c:a", "pcm_f64be" if be else "pcm_f64le"]
        if cname.startswith("pcm_f32") or (cname.startswith("pcm_") and sfmt in ("flt", "fltp")):
            return ["-c:a", "pcm_f32be" if be else "pcm_f32le"]
        if cname.startswith("pcm_s24") or bits == 24:
            return ["-c:a", "pcm_s24be" if be else "pcm_s24le"]
        if cname.startswith("pcm_s32") or bits == 32 or (sfmt in ("s32", "s32p") and bits not in (16, 24)):
            return ["-c:a", "pcm_s32be" if be else "pcm_s32le"]
        if cname.startswith(("pcm_s16", "pcm_u8", "pcm_s8")) or bits in (8, 16) or sfmt in ("s16", "s16p", "u8", "u8p"):
            return ["-c:a", "pcm_s16be" if be else "pcm_s16le"]
    return _codec_for_ext(ext_l, safe=False)


def find_audio_files(
        folder: Path,
        recursive: bool,
        progress_cb: Optional[Callable[[int, Path], bool]] = None,
        should_stop: Optional[Callable[[], bool]] = None,
) -> List[Path]:
    """Return only files that actually contain at least one audio stream.

    We *prefer* extensions for a quick pre-filter, but ultimately we verify with ffprobe.
    This makes the app work with FLAC and essentially any format FFmpeg can decode.

    progress_cb (called as progress_cb(found_so_far, current_path) per candidate) may
    return False to abort the scan; should_stop is checked by the probe workers too,
    so a cancel stops quickly even mid-scan.
    """
    pattern = "**/*" if recursive else "*"
    candidates: List[Path] = []
    for p in folder.glob(pattern):
        if not p.is_file():
            continue

        # Avoid re-processing output folders placed inside the source tree.
        if any(str(part).endswith("_432Hz") for part in p.parts):
            continue

        # Skip partial torrent chunk files and other non-media temp files by name.
        if p.name.startswith("~BitTorrentPartFile_"):
            continue

        # Skip temp files created during in-place replacement or atomic cover injection.
        if ".__tmp432__" in p.name or ".__arttmp__" in p.name:
            continue

        # Skip already-converted outputs when "same folder" mode is used.
        # (Output naming appends "_432" or "_432Hz" to the stem.)
        stem_l = p.stem.lower()
        if stem_l.endswith("_432") or stem_l.endswith("_432hz") or stem_l.endswith("_432_hz"):
            continue

        ext = p.suffix.lower()
        if ext in IGNORE_EXTS:
            continue
        candidates.append(p)

    # Unknown extensions are still probed; this supports rare formats, while obvious
    # non-media files were already skipped above. ffprobe subprocesses dominate the
    # scan cost, so probe candidates in parallel.
    probe = _probe_has_audio if should_stop is None else partial(_probe_has_audio, _stop=should_stop)
    out: List[Path] = []
    workers = max(1, min(8, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for p, has_audio in zip(candidates, ex.map(probe, candidates)):
            if has_audio:
                out.append(p)
            if progress_cb is not None:
                try:
                    if progress_cb(len(out), p) is False:
                        break
                except Exception:
                    pass
    return out


def _probe_has_audio(p: Path, _stop: Optional[Callable[[], bool]] = None) -> bool:
    if _stop is not None and _stop():
        return False
    has_audio, *_ = _probe_media_info(p)
    return has_audio


def _media_duration_seconds(path: Path) -> Optional[float]:
    """Container duration in seconds via cached probe or a lightweight ffprobe call."""
    try:
        p = path.expanduser().resolve()
        st = p.stat()
        key = (p, st.st_mtime_ns, st.st_size)
        with _PROBE_LOCK:
            cached = _DETAILED_PROBE_CACHE.get(key)
        if cached is not None and p in _MEDIA_INFO_CACHE:
            return cached.get("duration")
    except Exception:
        pass

    cmd = [_FFPROBE, "-v", "quiet", "-print_format", "json", "-show_format", str(path)]
    try:
        proc = _popen_run(cmd, capture_output=True, text=True, errors="ignore")
        if proc.returncode == 0 and proc.stdout:
            dur = json.loads(proc.stdout).get("format", {}).get("duration")
            if dur is not None:
                return float(dur)
    except Exception as e:
        logging.debug(f"Duration probe failed for {path.name}: {e}")
    return None


def _open_in_file_manager(path: Path) -> None:
    """Open a folder in the platform file manager (best effort)."""
    try:
        if os.name == "nt":
            os.startfile(str(path))  # Windows-only API
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as e:
        logging.warning(f"Could not open folder in file manager: {path} ({e})")


def _parallel_workers(has_video: bool = False) -> int:
    """Parallel conversions scaled to CPU cores.

    Audio batches scale up to 12 workers (saturating multi-core CPUs);
    multi-GB video batches cap at 4 workers to avoid disk I/O thrashing.
    """
    cores = os.cpu_count() or 2
    cap = 4 if has_video else 12
    return max(1, min(cap, cores - 1))


def _estimate_audio_bitrate_bps(path: Path) -> Optional[int]:
    """Fast audio bitrate estimate from up to the first 30 s of audio packets.

    MKV and similar containers may omit per-stream header bitrate and BPS tags.
    Sampling only the first 30 s avoids reading gigabytes of a 4K movie while
    keeping bitrate matching accurate.
    """
    try:
        cmd = [
            _FFPROBE, "-v", "quiet", "-print_format", "json",
            "-read_intervals", "%+30",
            "-select_streams", "a:0",
            "-show_entries", "packet=size,duration_time:format=duration",
            str(path),
        ]
        proc = _popen_run(cmd, capture_output=True, text=True, errors="ignore")
        if proc.returncode != 0 or not proc.stdout:
            return None
        data = json.loads(proc.stdout)
        packets = data.get("packets") or []
        total = sum(int(pkt.get("size") or 0) for pkt in packets)
        if total <= 0:
            return None
        pkt_dur = 0.0
        has_pkt_dur = False
        for pkt in packets:
            dt = pkt.get("duration_time")
            if dt is not None:
                try:
                    v = float(dt)
                    if v > 0:
                        pkt_dur += v
                        has_pkt_dur = True
                except (TypeError, ValueError):
                    pass
        dur = pkt_dur if (has_pkt_dur and pkt_dur > 0) else (data.get("format") or {}).get("duration")
        if not dur or float(dur) <= 0:
            return None
        bps = int(round(total * 8 / float(dur)))
        return bps if bps > 0 else None
    except Exception as e:
        logging.debug(f"Audio bitrate estimation failed for {path.name}: {e}")
        return None


_LOSSLESS_AUDIO_EXTS = {".wav", ".flac", ".aif", ".aiff", ".aifc", ".wv", ".ape", ".tta"}
_OPUS_SAMPLE_RATES = {8000, 12000, 16000, 24000, 48000}

# Thread-safe probe caches to avoid repeated ffprobe spawns per file (invalidated automatically on mtime/size change).
_PROBE_LOCK = threading.Lock()
_MEDIA_INFO_CACHE: dict[Path, Tuple[bool, bool, bool, Optional[int], Optional[int]]] = {}
_DETAILED_PROBE_CACHE: dict[Tuple[Path, int, int], dict] = {}


def _clear_probe_caches() -> None:
    with _PROBE_LOCK:
        _MEDIA_INFO_CACHE.clear()
        _DETAILED_PROBE_CACHE.clear()


def _extract_bps_from_tags(tags: dict) -> Optional[int]:
    """Read MKV/container BPS stream tags (e.g. 'BPS', 'BPS-eng') without spawning another ffprobe."""
    for k, v in (tags or {}).items():
        kl = str(k).lower()
        if kl == "bps" or kl.startswith("bps-"):
            s = str(v).strip()
            if s.isdigit():
                val = int(s)
                if val > 0:
                    return val
    return None


def _parse_probe_payload(path: Path, data: dict) -> dict:
    """Parse streams, audio parameters, duration, cover art and tags from one ffprobe JSON payload."""
    ext_l = path.suffix.lower()
    has_audio = False
    has_real_video = False
    has_attached_pic = False
    audio_streams: List[dict] = []
    pics: List[dict] = []
    audio_tags: dict[str, str] = {}

    fmt = data.get("format") or {}
    fmt_tags_raw = fmt.get("tags") or {}
    duration: Optional[float] = None
    try:
        if fmt.get("duration") is not None:
            duration = float(fmt["duration"])
    except (TypeError, ValueError):
        duration = None

    for stream in data.get("streams", []) or []:
        ctype = stream.get("codec_type")
        stags = stream.get("tags") or {}
        if ctype == "audio":
            has_audio = True
            sr_str = stream.get("sample_rate")
            sr_val = int(sr_str) if (sr_str and str(sr_str).isdigit()) else 44100
            br_str = stream.get("bit_rate")
            br_val = int(br_str) if (br_str and str(br_str).isdigit()) else _extract_bps_from_tags(stags)
            bits_raw = stream.get("bits_per_raw_sample")
            bits_val = int(bits_raw) if (bits_raw and str(bits_raw).isdigit()) else 0
            try:
                ch_val = int(stream.get("channels") or 0)
            except (TypeError, ValueError):
                ch_val = 0
            audio_streams.append({
                "index": int(stream.get("index", 0)),
                "sample_rate": sr_val,
                "bit_rate": br_val,
                "channels": ch_val,
                "codec_name": (stream.get("codec_name") or "").lower(),
                "sample_fmt": (stream.get("sample_fmt") or "").lower(),
                "bits_per_raw_sample": bits_val,
            })
            if not audio_tags:
                for k, v in stags.items():
                    kl = k.lower()
                    if kl not in _TECHNICAL_TAG_KEYS and not kl.startswith("metadata_block_picture"):
                        val = str(v).strip()
                        if val:
                            audio_tags[kl] = val
        elif ctype == "video":
            disp = stream.get("disposition") or {}
            try:
                attached = int(disp.get("attached_pic", 0)) == 1
            except Exception:
                attached = False
            cname = (stream.get("codec_name") or "").lower()
            nb_frames = stream.get("nb_frames")
            if not attached and ext_l in AUDIO_ONLY_EXTS and cname in _IMAGE_CODECS and nb_frames in (None, "1", 1):
                attached = True
            if attached:
                has_attached_pic = True
                stags_l = {k.lower(): str(v) for k, v in stags.items()}
                pics.append({
                    "index": int(stream.get("index", 0)),
                    "codec_name": cname,
                    "width": int(stream.get("width") or 0),
                    "height": int(stream.get("height") or 0),
                    "comment": stags_l.get("comment", ""),
                    "title": stags_l.get("title", ""),
                    "filename": stags_l.get("filename", ""),
                    "mimetype": stags_l.get("mimetype", ""),
                    "is_attachment": False,
                    "stream": stream,
                })
            else:
                has_real_video = True
        elif ctype == "attachment":
            stags_l = {k.lower(): str(v) for k, v in stags.items()}
            mime = stags_l.get("mimetype", "").lower()
            if mime.startswith("image/"):
                has_attached_pic = True
                pics.append({
                    "index": int(stream.get("index", 0)),
                    "codec_name": "png" if "png" in mime else ("mjpeg" if "jpeg" in mime or "jpg" in mime else ""),
                    "width": 0,
                    "height": 0,
                    "comment": stags_l.get("comment", ""),
                    "title": stags_l.get("title", ""),
                    "filename": stags_l.get("filename", ""),
                    "mimetype": mime,
                    "is_attachment": True,
                    "stream": stream,
                })

    for i, pic in enumerate(pics):
        pic["pic_type"] = _pic_type_from_stream(pic["stream"], is_first=(i == 0))
        pic["description"] = pic.get("title") or ""
        pic.pop("stream", None)
    pics.sort(key=lambda pic: (0 if pic["pic_type"] == 3 else 1))

    merged_tags: dict[str, str] = dict(audio_tags)
    for k, v in fmt_tags_raw.items():
        kl = k.lower()
        if kl not in _TECHNICAL_TAG_KEYS and not kl.startswith("metadata_block_picture"):
            val = str(v).strip()
            if val:
                merged_tags[kl] = val

    sample_rate: Optional[int] = audio_streams[0]["sample_rate"] if audio_streams else None
    bit_rate: Optional[int] = audio_streams[0]["bit_rate"] if audio_streams else None

    # Use format.bit_rate for lossy audio-only files when stream header omits bit_rate (saves an extra ffprobe).
    if has_audio and bit_rate is None and (not has_real_video) and (ext_l not in _LOSSLESS_AUDIO_EXTS):
        fbr_str = fmt.get("bit_rate")
        if fbr_str and str(fbr_str).isdigit():
            fbr = int(fbr_str)
            # On very short clips (<15s) with cover art, image bytes can inflate format.bit_rate; use packet sample then.
            if fbr >= 32000 and ((not has_attached_pic) or (duration is not None and duration >= 15.0)):
                bit_rate = fbr

    # Only fall back to 30-second packet sampling for lossy formats whose bitrate is still unknown.
    if has_audio and bit_rate is None and (ext_l not in _LOSSLESS_AUDIO_EXTS):
        bit_rate = _estimate_audio_bitrate_bps(path)

    return {
        "has_audio": has_audio,
        "has_real_video": has_real_video,
        "has_attached_pic": has_attached_pic,
        "sample_rate": sample_rate,
        "bit_rate": bit_rate,
        "audio_streams": audio_streams,
        "duration": duration,
        "pics": pics,
        "tags": merged_tags,
    }


def _probe_detailed_info(path: Path) -> dict:
    """Single-call cached media probe returning streams, bitrate, duration, cover art and tags."""
    p = path.expanduser().resolve()
    stat_key: Optional[Tuple[Path, int, int]] = None
    try:
        st = p.stat()
        stat_key = (p, st.st_mtime_ns, st.st_size)
    except OSError:
        stat_key = None

    with _PROBE_LOCK:
        if stat_key is not None and stat_key in _DETAILED_PROBE_CACHE and p in _MEDIA_INFO_CACHE:
            return _DETAILED_PROBE_CACHE[stat_key]

    # --- Method 1: single ffprobe JSON (-show_streams -show_format) ---
    cmd_probe = [
        _FFPROBE, "-v", "quiet", "-print_format", "json",
        "-show_streams", "-show_format", str(p),
    ]
    try:
        process = _popen_run(cmd_probe, capture_output=True, text=True, check=False, errors="ignore")
        if process.returncode == 0 and process.stdout:
            info = _parse_probe_payload(p, json.loads(process.stdout))
            summary = (
                info["has_audio"], info["has_real_video"], info["has_attached_pic"],
                info["sample_rate"], info["bit_rate"],
            )
            with _PROBE_LOCK:
                _MEDIA_INFO_CACHE[p] = summary
                if stat_key is not None:
                    _DETAILED_PROBE_CACHE[stat_key] = info
            return info
    except Exception as e:
        logging.warning(f"ffprobe probe failed for {p.name}: {e}", exc_info=False)

    # --- Method 2: ffmpeg -i parse (fallback) ---
    has_audio = False
    has_real_video = False
    has_attached_pic = False
    sample_rate: Optional[int] = None
    bit_rate: Optional[int] = None
    cmd_ffmpeg = [_FFMPEG, "-i", str(p)]
    try:
        process = _popen_run(cmd_ffmpeg, capture_output=True, text=True, check=False, errors="ignore")
        output = process.stderr or ""
        if "Audio:" in output:
            has_audio = True
        for ln in output.splitlines():
            if "Video:" in ln:
                if "(attached pic)" in ln.lower():
                    has_attached_pic = True
                else:
                    has_real_video = True
        if has_audio:
            sr_match = re.search(r"(\d+)\s*Hz", output)
            br_match = re.search(r"(\d+)\s*kb/s", output)
            if sr_match:
                sample_rate = int(sr_match.group(1))
            if br_match:
                bit_rate = int(br_match.group(1)) * 1000
            if sample_rate is None:
                sample_rate = 44100
    except Exception as e:
        logging.warning(f"ffmpeg probe failed for {p.name}: {e}", exc_info=False)

    if has_audio and bit_rate is None and (p.suffix.lower() not in _LOSSLESS_AUDIO_EXTS):
        bit_rate = _estimate_audio_bitrate_bps(p)

    info = {
        "has_audio": has_audio,
        "has_real_video": has_real_video,
        "has_attached_pic": has_attached_pic,
        "sample_rate": sample_rate,
        "bit_rate": bit_rate,
        "audio_streams": ([{"index": 0, "sample_rate": sample_rate or 44100, "bit_rate": bit_rate,
                            "channels": 0, "codec_name": "", "sample_fmt": "", "bits_per_raw_sample": 0}]
                          if has_audio else []),
        "duration": None,
        "pics": [],
        "tags": {},
    }
    summary = (has_audio, has_real_video, has_attached_pic, sample_rate, bit_rate)
    with _PROBE_LOCK:
        _MEDIA_INFO_CACHE[p] = summary
        if stat_key is not None:
            _DETAILED_PROBE_CACHE[stat_key] = info
    return info


def _probe_media_info(path: Path) -> Tuple[bool, bool, bool, Optional[int], Optional[int]]:
    """Probe media streams.

    Returns: (has_audio, has_real_video, has_attached_pic, sample_rate_hz, bit_rate_bps)

    - "real video" excludes embedded cover art (attached_pic).
    - sample_rate_hz is guaranteed when has_audio=True (falls back to 44100 if needed).
    """
    info = _probe_detailed_info(path)
    return (
        info["has_audio"],
        info["has_real_video"],
        info["has_attached_pic"],
        info["sample_rate"],
        info["bit_rate"],
    )


def _get_audio_metadata(path: Path) -> Tuple[Optional[int], Optional[int]]:
    # Backwards-compatible wrapper used by older code paths.
    has_audio, _, _, sr, br = _probe_media_info(path)
    if not has_audio:
        return None, None
    return sr, br


# =============================================================================
# 2.  Cover-art & metadata preservation + 432 Hz conversion
# =============================================================================

_IMAGE_CODECS = {"mjpeg", "png", "bmp", "webp", "gif", "tiff"}
_DIRECT_COPY_PIC_CODECS = {"mjpeg", "png"}

# Output containers grouped by how cover art must be embedded:
# - Native FFmpeg attached_pic video stream mapping
_NATIVE_PIC_EXTS = {".mp3", ".m4a", ".m4b", ".mp4", ".flac", ".aif", ".aiff", ".aifc"}
# - Ogg/Opus Vorbis comments via METADATA_BLOCK_PICTURE (ffmetadata file, avoids Windows CLI limit)
_OGG_PIC_EXTS = {".ogg", ".oga", ".opus"}
# - Matroska audio attachments (-attach)
_MKA_PIC_EXTS = {".mka", ".mkv"}
# - Post-mux container tag injection (FFmpeg muxers cannot write cover art for these)
_POST_INJECT_EXTS = {".wav", ".wma", ".aac", ".wv"}

_TECHNICAL_TAG_KEYS = {
    "encoder", "encoded_by", "handler_name", "vendor_id", "duration",
    "creation_time", "compatible_brands", "major_brand", "minor_version",
    "language", "bps", "bps-eng", "number_of_frames", "number_of_bytes",
    "_statistics_writing_app", "_statistics_writing_date_utc", "_statistics_tags",
}

_PIC_COMMENT_TO_TYPE = {
    "other": 0,
    "32x32 pixels 'file icon'": 1,
    "other file icon": 2,
    "cover (front)": 3,
    "cover (back)": 4,
    "leaflet page": 5,
    "media (e.g. label side of cd)": 6,
    "lead artist/lead performer/soloist": 7,
    "artist/performer": 8,
    "conductor": 9,
    "band/orchestra": 10,
    "composer": 11,
    "lyricist/text writer": 12,
    "recording location": 13,
    "during recording": 14,
    "during performance": 15,
    "movie/video screen capture": 16,
    "a bright coloured fish": 17,
    "illustration": 18,
    "band/artist logotype": 19,
    "publisher/studio logotype": 20,
}


def _pic_type_from_stream(stream: dict, is_first: bool) -> int:
    tags = {k.lower(): str(v) for k, v in (stream.get("tags") or {}).items()}
    comment = tags.get("comment", "").strip().lower()
    filename = tags.get("filename", "").strip().lower()
    if comment in _PIC_COMMENT_TO_TYPE:
        ptype = _PIC_COMMENT_TO_TYPE[comment]
        # Treat generic "Other" on the primary cover as Front Cover so Explorer/players show it.
        return 3 if (is_first and ptype == 0) else ptype
    if "back" in comment or "back" in filename:
        return 4
    if "front" in comment or "cover" in filename or "folder" in filename:
        return 3
    return 3 if is_first else 0


def _probe_cover_and_tags(path: Path) -> Tuple[List[dict], dict[str, str]]:
    """Return embedded cover-art descriptors and clean text tags from the cached single probe."""
    info = _probe_detailed_info(path)
    return [dict(p) for p in info.get("pics", [])], dict(info.get("tags", {}))


def _detect_image_mime(data: bytes, fallback_mime: str = "image/jpeg") -> Tuple[str, str]:
    """Identify JPEG/PNG directly from file magic bytes."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", ".jpg"
    if fallback_mime == "image/png":
        return "image/png", ".png"
    return "image/jpeg", ".jpg"


def _parse_image_dimensions(data: bytes, mime: str) -> Tuple[int, int]:
    """Parse (width, height) from PNG IHDR or JPEG SOF markers (pure stdlib)."""
    try:
        if mime == "image/png" or data.startswith(b"\x89PNG\r\n\x1a\n"):
            if len(data) >= 24 and data[12:16] == b"IHDR":
                w, h = struct.unpack_from(">II", data, 16)
                return int(w), int(h)
        if data.startswith(b"\xff\xd8"):
            pos = 2
            n = len(data)
            sof_markers = {
                0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
            }
            while pos + 4 <= n:
                if data[pos] != 0xFF:
                    pos += 1
                    continue
                while pos < n and data[pos] == 0xFF:
                    pos += 1
                if pos >= n:
                    break
                marker = data[pos]
                pos += 1
                if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                    continue
                if pos + 2 > n:
                    break
                seg_len = struct.unpack_from(">H", data, pos)[0]
                if seg_len < 2 or pos + seg_len > n:
                    break
                if marker in sof_markers and seg_len >= 7:
                    h, w = struct.unpack_from(">HH", data, pos + 3)
                    return int(w), int(h)
                pos += seg_len
    except Exception:
        pass
    return 0, 0


def _extract_cover_images(
    src: Path,
    pics: List[dict],
    work_dir: Path,
    *,
    max_count: Optional[int] = None,
) -> List[dict]:
    """Extract cover image(s) from src as clean JPEG or PNG files."""
    selected = pics[:max_count] if max_count is not None else pics
    extracted: List[dict] = []

    for i, pic in enumerate(selected):
        idx = pic["index"]
        cname = pic.get("codec_name", "")
        out_path: Optional[Path] = None

        if pic.get("is_attachment"):
            raw_path = work_dir / f"att_{i}.bin"
            r_att = _popen_run(
                [_FFMPEG, "-y", f"-dump_attachment:{idx}", str(raw_path), "-i", str(src)],
                capture_output=True, text=False,
            )
            if raw_path.is_file() and raw_path.stat().st_size > 0:
                raw_bytes = raw_path.read_bytes()
                if raw_bytes.startswith(b"\xff\xd8\xff") or raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
                    _, real_ext = _detect_image_mime(raw_bytes)
                    out_path = work_dir / f"cover_{i}{real_ext}"
                    out_path.write_bytes(raw_bytes)
                else:
                    # Normalize exotic attachment image formats (WebP/BMP/GIF) to JPEG.
                    norm_path = work_dir / f"cover_{i}.jpg"
                    r_norm = _popen_run(
                        [_FFMPEG, "-y", "-i", str(raw_path), "-frames:v", "1", "-c:v", "mjpeg", "-q:v", "2", str(norm_path)],
                        capture_output=True, text=False,
                    )
                    if r_norm.returncode == 0 and norm_path.is_file() and norm_path.stat().st_size > 0:
                        out_path = norm_path
            else:
                logging.debug(f"Attachment dump returned {r_att.returncode} for {src.name} stream {idx}")
        else:
            if cname in _DIRECT_COPY_PIC_CODECS:
                cand_ext = ".png" if cname == "png" else ".jpg"
                cand = work_dir / f"cover_{i}{cand_ext}"
                r_copy = _popen_run(
                    [_FFMPEG, "-y", "-i", str(src), "-map", f"0:{idx}", "-frames:v", "1", "-c:v", "copy", str(cand)],
                    capture_output=True, text=False,
                )
                if r_copy.returncode == 0 and cand.is_file() and cand.stat().st_size > 0:
                    data_chk = cand.read_bytes()
                    if data_chk.startswith(b"\xff\xd8\xff") or data_chk.startswith(b"\x89PNG\r\n\x1a\n"):
                        out_path = cand

            if out_path is None:
                # Re-encode non-JPEG/PNG (e.g. WebP, BMP, GIF) or uncopyable streams to clean JPEG.
                cand = work_dir / f"cover_{i}.jpg"
                r_enc = _popen_run(
                    [_FFMPEG, "-y", "-i", str(src), "-map", f"0:{idx}", "-frames:v", "1", "-c:v", "mjpeg", "-q:v", "2", str(cand)],
                    capture_output=True, text=False,
                )
                if r_enc.returncode == 0 and cand.is_file() and cand.stat().st_size > 0:
                    out_path = cand

        if out_path is None:
            continue

        img_data = out_path.read_bytes()
        if not img_data:
            continue
        mime, real_ext = _detect_image_mime(img_data, "image/png" if out_path.suffix == ".png" else "image/jpeg")
        if out_path.suffix.lower() != real_ext:
            fixed_path = out_path.with_suffix(real_ext)
            out_path.replace(fixed_path)
            out_path = fixed_path
        w, h = _parse_image_dimensions(img_data, mime)
        if w <= 0 or h <= 0:
            w = int(pic.get("width") or 0)
            h = int(pic.get("height") or 0)
        extracted.append({
            "path": out_path,
            "data": img_data,
            "mime": mime,
            "ext": real_ext,
            "width": w,
            "height": h,
            "pic_type": int(pic.get("pic_type", 3 if i == 0 else 0)),
            "description": str(pic.get("description") or ""),
        })

    return extracted


def _encode_synchsafe(n: int) -> bytes:
    if n < 0 or n > 0x0FFFFFFF:
        raise ValueError(f"ID3v2 tag size out of synchsafe range: {n}")
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _decode_synchsafe(b: bytes) -> int:
    return ((b[0] & 0x7F) << 21) | ((b[1] & 0x7F) << 14) | ((b[2] & 0x7F) << 7) | (b[3] & 0x7F)


def _build_id3v23_tag(covers: List[dict], tags: Optional[dict[str, str]] = None) -> bytes:
    """Build a spec-compliant ID3v2.3.0 tag with UTF-16 text frames and APIC picture frame(s)."""
    tags = tags or {}
    parts: List[bytes] = []

    def _add_frame(fid: bytes, payload: bytes) -> None:
        parts.append(fid + struct.pack(">I", len(payload)) + b"\x00\x00" + payload)

    text_map = [
        (("title",), b"TIT2"),
        (("artist",), b"TPE1"),
        (("album",), b"TALB"),
        (("album_artist", "albumartist", "band"), b"TPE2"),
        (("genre",), b"TCON"),
        (("track", "tracknumber"), b"TRCK"),
        (("disc", "discnumber", "tpos"), b"TPOS"),
        (("composer",), b"TCOM"),
        (("publisher", "organization"), b"TPUB"),
    ]
    for keys, fid in text_map:
        val = next((tags[k] for k in keys if tags.get(k)), "")
        if val:
            _add_frame(fid, b"\x01" + val.encode("utf-16"))

    raw_date = tags.get("date") or tags.get("year") or ""
    ym = re.search(r"\b(\d{4})\b", raw_date)
    if ym:
        _add_frame(b"TYER", b"\x00" + ym.group(1).encode("ascii"))

    comment = tags.get("comment") or ""
    if comment:
        _add_frame(b"COMM", b"\x01eng\xff\xfe\x00\x00" + comment.encode("utf-16"))

    for cov in covers:
        mime_b = cov["mime"].encode("latin-1", errors="ignore")
        pic_type = int(cov.get("pic_type", 3)) & 0xFF
        desc = str(cov.get("description") or "")
        try:
            desc_ascii = desc.encode("ascii")
            apic = b"\x00" + mime_b + b"\x00" + bytes([pic_type]) + desc_ascii + b"\x00" + cov["data"]
        except UnicodeEncodeError:
            apic = b"\x01" + mime_b + b"\x00" + bytes([pic_type]) + desc.encode("utf-16") + b"\x00\x00" + cov["data"]
        _add_frame(b"APIC", apic)

    body = b"".join(parts)
    return b"ID3\x03\x00\x00" + _encode_synchsafe(len(body)) + body


def _walk_wav_chunks(f) -> Tuple[bytes, int, Optional[int], Optional[int], List[Tuple[bytes, int, int, int]]]:
    """Walk RIFF/RF64 WAV chunk headers without reading audio payload into RAM.

    Returns: (magic, riff_size, ds64_payload_offset, data_size_64, chunks)
    where each chunk entry is (chunk_id, chunk_start, payload_size, next_chunk_pos).
    """
    f.seek(0, os.SEEK_END)
    file_size = f.tell()
    if file_size < 12:
        raise ValueError("File too small to be a WAV container")
    f.seek(0)
    hdr = f.read(12)
    magic, riff_size_32, form = hdr[:4], struct.unpack_from("<I", hdr, 4)[0], hdr[8:12]
    if magic not in (b"RIFF", b"RF64") or form != b"WAVE":
        raise ValueError(f"Not a RIFF/RF64 WAVE file (got {magic!r}/{form!r})")

    ds64_payload_offset: Optional[int] = None
    riff_size: int = riff_size_32
    data_size_64: Optional[int] = None
    chunks: List[Tuple[bytes, int, int, int]] = []

    pos = 12
    limit = file_size
    while pos + 8 <= limit:
        f.seek(pos)
        chdr = f.read(8)
        if len(chdr) < 8:
            break
        cid = chdr[:4]
        csize_32 = struct.unpack_from("<I", chdr, 4)[0]
        if magic == b"RF64" and cid == b"ds64" and ds64_payload_offset is None and csize_32 >= 28:
            ds64_payload_offset = pos + 8
            ds64_head = f.read(24)
            if len(ds64_head) == 24:
                riff_size, data_size_64, _ = struct.unpack_from("<QQQ", ds64_head, 0)
        actual_size = data_size_64 if (magic == b"RF64" and cid == b"data" and csize_32 == 0xFFFFFFFF and data_size_64 is not None) else csize_32
        next_pos = pos + 8 + actual_size + (actual_size & 1)
        if next_pos > file_size + 1:
            break
        chunks.append((cid, pos, actual_size, min(next_pos, file_size)))
        pos = next_pos

    return magic, riff_size, ds64_payload_offset, data_size_64, chunks


def _read_wav_id3_chunk(path: Path) -> Optional[bytes]:
    """Return raw ID3v2 bytes from a WAV file's RIFF 'id3 '/'ID3 ' chunk if it contains cover art."""
    try:
        with open(path, "rb") as f:
            _, _, _, _, chunks = _walk_wav_chunks(f)
            for cid, cstart, csize, _ in chunks:
                if cid in (b"id3 ", b"ID3 ") and 10 <= csize <= 64 * 1024 * 1024:
                    f.seek(cstart + 8)
                    payload = f.read(csize)
                    if payload.startswith(b"ID3") and (b"APIC" in payload or b"PIC" in payload):
                        return payload
    except Exception as e:
        logging.debug(f"Could not read RIFF id3 chunk from {path.name}: {e}")
    return None


def _inject_wav_id3_chunk(wav_path: Path, id3_data: bytes) -> None:
    """Append (or replace trailing) RIFF 'id3 ' chunk in-place without loading PCM audio into RAM."""
    if not id3_data or not id3_data.startswith(b"ID3"):
        raise ValueError("Invalid ID3v2 payload for WAV chunk injection")

    with open(wav_path, "r+b") as f:
        f.seek(0, os.SEEK_END)
        orig_file_size = f.tell()
        f.seek(0)
        orig_header = f.read(12)

        magic, _, ds64_payload_offset, _, chunks = _walk_wav_chunks(f)
        orig_ds64_size_bytes: Optional[bytes] = None
        if magic == b"RF64":
            if ds64_payload_offset is None:
                raise ValueError("RF64 WAV missing ds64 chunk")
            f.seek(ds64_payload_offset)
            orig_ds64_size_bytes = f.read(8)

        # If the final chunk is already an id3/ID3 chunk, overwrite it cleanly instead of duplicating.
        if chunks and chunks[-1][0] in (b"id3 ", b"ID3 "):
            write_pos = chunks[-1][1]
        elif chunks:
            write_pos = chunks[-1][3]
        else:
            write_pos = orig_file_size

        lead_pad = b"\x00" if (write_pos & 1) else b""
        tail_pad = b"\x00" if (len(id3_data) & 1) else b""
        chunk = b"id3 " + struct.pack("<I", len(id3_data)) + id3_data + tail_pad
        new_end = write_pos + len(lead_pad) + len(chunk)
        new_riff_size = new_end - 8

        if magic == b"RIFF" and new_riff_size > 0xFFFFFFFF:
            raise ValueError("WAV file exceeds 4 GB RIFF limit; skipping id3 chunk injection")

        try:
            f.seek(write_pos)
            f.write(lead_pad)
            f.write(chunk)
            f.truncate(new_end)
            if magic == b"RIFF":
                f.seek(4)
                f.write(struct.pack("<I", new_riff_size))
            else:
                assert ds64_payload_offset is not None
                f.seek(ds64_payload_offset)
                f.write(struct.pack("<Q", new_riff_size))
            f.flush()
        except Exception:
            # Roll back header and size so dst WAV is never left corrupted.
            try:
                f.seek(0)
                f.write(orig_header)
                if orig_ds64_size_bytes is not None and ds64_payload_offset is not None:
                    f.seek(ds64_payload_offset)
                    f.write(orig_ds64_size_bytes)
                f.truncate(orig_file_size)
                f.flush()
            except Exception:
                pass
            raise


def _build_flac_picture_b64(cover: dict) -> str:
    """Encode a cover dict into a standard Base64 FLAC METADATA_BLOCK_PICTURE string (for Ogg/Opus)."""
    mime_b = cover["mime"].encode("ascii", errors="ignore")
    desc_b = str(cover.get("description") or "").encode("utf-8")
    pic_type = int(cover.get("pic_type", 3))
    w = int(cover.get("width") or 0)
    h = int(cover.get("height") or 0)
    data = cover["data"]
    block = (
        struct.pack(">II", pic_type, len(mime_b))
        + mime_b
        + struct.pack(">I", len(desc_b))
        + desc_b
        + struct.pack(">IIIII", w, h, 24, 0, len(data))
        + data
    )
    return base64.b64encode(block).decode("ascii")


def _write_ffmetadata_picture(cover: dict, meta_path: Path) -> None:
    b64_pic = _build_flac_picture_b64(cover)
    meta_path.write_text(f";FFMETADATA1\nMETADATA_BLOCK_PICTURE={b64_pic}\n", encoding="utf-8")


# ASF / WMA GUID constants (mixed-endian Windows GUID byte order)
_ASF_HEADER_GUID = uuid.UUID("75B22630-668E-11CF-A6D9-00AA0062CE6C").bytes_le
_ASF_FILE_PROPS_GUID = uuid.UUID("8CABDCA1-A947-11CF-8EE4-00C00C205365").bytes_le
_ASF_EXT_CONTENT_DESC_GUID = uuid.UUID("D2D0A440-E307-11D2-97F0-00A0C95EA850").bytes_le
_ASF_HEADER_EXT_GUID = uuid.UUID("5FBF03B5-A92E-11CF-8EE3-00C00C205365").bytes_le
_ASF_HEADER_EXT_RES1_GUID = uuid.UUID("ABD3D211-A9BA-11CF-8EE6-00C00C205365").bytes_le
_ASF_METADATA_LIB_GUID = uuid.UUID("44231C94-9498-49D1-A141-1D134E457054").bytes_le


def _build_wm_picture(cover: dict) -> bytes:
    """Build an ASF WM_PICTURE binary payload (spec-compliant for Windows Explorer, WMP, FFmpeg)."""
    mime_u16 = (cover["mime"] + "\x00").encode("utf-16-le")
    desc_u16 = (str(cover.get("description") or "") + "\x00").encode("utf-16-le")
    data = cover["data"]
    pic_type = int(cover.get("pic_type", 3)) & 0xFF
    return struct.pack("<BI", pic_type, len(data)) + mime_u16 + desc_u16 + data


def _inject_wma_covers(wma_path: Path, covers: List[dict]) -> None:
    """Inject WM/Picture cover art into a WMA/ASF file atomically (supports both <64KB and >64KB)."""
    if not covers:
        return
    wm_pics = [_build_wm_picture(c) for c in covers]
    name_u16 = "WM/Picture\x00".encode("utf-16-le")
    # Extended Content Description uses uint16 value length (<=65535); Metadata Library uses uint32.
    use_ext_content = all(len(p) <= 65535 for p in wm_pics)

    with open(wma_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        orig_file_size = f.tell()
        if orig_file_size < 30:
            raise ValueError("File too small to be an ASF/WMA container")
        f.seek(0)
        head30 = f.read(30)
        if head30[:16] != _ASF_HEADER_GUID:
            raise ValueError("Not a valid ASF/WMA header")
        hdr_size, num_objs, res1, res2 = struct.unpack_from("<QIBB", head30, 16)
        if hdr_size < 30 or hdr_size > orig_file_size:
            raise ValueError(f"Invalid ASF header size: {hdr_size}")
        f.seek(0)
        orig_hdr = f.read(hdr_size)

    def _strip_ecd_pictures(raw_obj: bytes) -> List[bytes]:
        count = struct.unpack_from("<H", raw_obj, 24)[0]
        p = 26
        kept: List[bytes] = []
        end = len(raw_obj)
        for _ in range(count):
            if p + 2 > end:
                break
            nlen = struct.unpack_from("<H", raw_obj, p)[0]
            p += 2
            nbytes = raw_obj[p:p + nlen]
            p += nlen
            if p + 4 > end:
                break
            dtype, vlen = struct.unpack_from("<HH", raw_obj, p)
            p += 4
            vbytes = raw_obj[p:p + vlen]
            p += vlen
            if nbytes.decode("utf-16-le", errors="ignore").rstrip("\x00").lower() != "wm/picture":
                kept.append(struct.pack("<H", nlen) + nbytes + struct.pack("<HH", dtype, vlen) + vbytes)
        return kept

    def _strip_ml_pictures(raw_ml: bytes) -> List[bytes]:
        count = struct.unpack_from("<H", raw_ml, 24)[0]
        p = 26
        kept: List[bytes] = []
        end = len(raw_ml)
        for _ in range(count):
            if p + 12 > end:
                break
            lang_idx, stream_num, nlen, dtype, dlen = struct.unpack_from("<HHHHI", raw_ml, p)
            rec_end = p + 12 + nlen + dlen
            if rec_end > end:
                break
            nbytes = raw_ml[p + 12:p + 12 + nlen]
            if nbytes.decode("utf-16-le", errors="ignore").rstrip("\x00").lower() != "wm/picture":
                kept.append(raw_ml[p:rec_end])
            p = rec_end
        return kept

    def _make_ml_records() -> List[bytes]:
        return [
            struct.pack("<HHHHI", 0, 0, len(name_u16), 1, len(pic)) + name_u16 + pic
            for pic in wm_pics
        ]

    sub_objs: List[Tuple[bytes, bytearray]] = []
    pos = 30
    found_ext_content = False
    found_hdr_ext = False

    for _ in range(num_objs):
        if pos + 24 > hdr_size:
            break
        oguid = orig_hdr[pos:pos + 16]
        osize = struct.unpack_from("<Q", orig_hdr, pos + 16)[0]
        if osize < 24 or pos + osize > hdr_size:
            raise ValueError("Corrupt ASF sub-object size")
        raw_obj = orig_hdr[pos:pos + osize]
        pos += osize

        if oguid == _ASF_EXT_CONTENT_DESC_GUID:
            found_ext_content = True
            kept = _strip_ecd_pictures(raw_obj)
            if use_ext_content:
                for pic in wm_pics:
                    kept.append(struct.pack("<H", len(name_u16)) + name_u16 + struct.pack("<HH", 1, len(pic)) + pic)
            body = struct.pack("<H", len(kept)) + b"".join(kept)
            raw_obj = _ASF_EXT_CONTENT_DESC_GUID + struct.pack("<Q", 24 + len(body)) + body

        elif oguid == _ASF_HEADER_EXT_GUID and len(raw_obj) >= 46:
            found_hdr_ext = True
            ext_r1 = raw_obj[24:40]
            ext_r2 = raw_obj[40:42]
            dsize = struct.unpack_from("<I", raw_obj, 42)[0]
            ext_data = raw_obj[46:46 + dsize]

            # Walk sub-objects inside Header Extension Object to merge with any existing Metadata Library.
            ep = 0
            ext_subs: List[bytes] = []
            found_ml = False
            while ep + 24 <= len(ext_data):
                eguid = ext_data[ep:ep + 16]
                esize = struct.unpack_from("<Q", ext_data, ep + 16)[0]
                if esize < 24 or ep + esize > len(ext_data):
                    ext_subs.append(ext_data[ep:])
                    break
                esub = ext_data[ep:ep + esize]
                ep += esize
                if eguid == _ASF_METADATA_LIB_GUID:
                    found_ml = True
                    kept_ml = _strip_ml_pictures(esub)
                    if not use_ext_content:
                        kept_ml.extend(_make_ml_records())
                    if kept_ml:
                        ml_body = struct.pack("<H", len(kept_ml)) + b"".join(kept_ml)
                        ext_subs.append(_ASF_METADATA_LIB_GUID + struct.pack("<Q", 24 + len(ml_body)) + ml_body)
                else:
                    ext_subs.append(esub)

            if (not use_ext_content) and (not found_ml):
                ml_recs = _make_ml_records()
                ml_body = struct.pack("<H", len(ml_recs)) + b"".join(ml_recs)
                ext_subs.append(_ASF_METADATA_LIB_GUID + struct.pack("<Q", 24 + len(ml_body)) + ml_body)

            new_ext_data = b"".join(ext_subs)
            raw_obj = (
                _ASF_HEADER_EXT_GUID
                + struct.pack("<Q", 46 + len(new_ext_data))
                + ext_r1 + ext_r2
                + struct.pack("<I", len(new_ext_data))
                + new_ext_data
            )

        sub_objs.append((oguid, bytearray(raw_obj)))

    if use_ext_content and not found_ext_content:
        descs = [
            struct.pack("<H", len(name_u16)) + name_u16 + struct.pack("<HH", 1, len(pic)) + pic
            for pic in wm_pics
        ]
        body = struct.pack("<H", len(descs)) + b"".join(descs)
        sub_objs.append((
            _ASF_EXT_CONTENT_DESC_GUID,
            bytearray(_ASF_EXT_CONTENT_DESC_GUID + struct.pack("<Q", 24 + len(body)) + body),
        ))
    elif (not use_ext_content) and not found_hdr_ext:
        ml_recs = _make_ml_records()
        ml_body = struct.pack("<H", len(ml_recs)) + b"".join(ml_recs)
        ml_obj = _ASF_METADATA_LIB_GUID + struct.pack("<Q", 24 + len(ml_body)) + ml_body
        hdr_ext = (
            _ASF_HEADER_EXT_GUID
            + struct.pack("<Q", 46 + len(ml_obj))
            + _ASF_HEADER_EXT_RES1_GUID + struct.pack("<HI", 6, len(ml_obj))
            + ml_obj
        )
        sub_objs.append((_ASF_HEADER_EXT_GUID, bytearray(hdr_ext)))

    new_hdr_size = 30 + sum(len(o) for _, o in sub_objs)
    total_new_file_size = new_hdr_size + (orig_file_size - hdr_size)

    # Update File Size in ASF File Properties Object (offset 40 = 16B GUID + 8B size + 16B FileID).
    for oguid, raw_obj in sub_objs:
        if oguid == _ASF_FILE_PROPS_GUID and len(raw_obj) >= 48:
            struct.pack_into("<Q", raw_obj, 40, total_new_file_size)

    new_hdr = (
        _ASF_HEADER_GUID
        + struct.pack("<QIBB", new_hdr_size, len(sub_objs), res1, res2)
        + b"".join(bytes(o) for _, o in sub_objs)
    )

    tmp_path = wma_path.with_name(f"{wma_path.name}.__arttmp__")
    try:
        with open(wma_path, "rb") as src_f, open(tmp_path, "wb") as dst_f:
            dst_f.write(new_hdr)
            src_f.seek(hdr_size)
            shutil.copyfileobj(src_f, dst_f, length=1024 * 1024)
        os.replace(str(tmp_path), str(wma_path))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass


def _inject_aac_id3(aac_path: Path, id3_data: bytes) -> None:
    """Prepend an ID3v2.3 tag (metadata + APIC) to a raw ADTS .aac file atomically."""
    if not id3_data or not id3_data.startswith(b"ID3"):
        raise ValueError("Invalid ID3v2 payload for AAC injection")

    audio_offset = 0
    with open(aac_path, "rb") as f:
        f.seek(0, os.SEEK_END)
        fsize = f.tell()
        f.seek(0)
        head = f.read(10)
        if len(head) == 10 and head[:3] == b"ID3":
            tag_sz = _decode_synchsafe(head[6:10])
            footer_sz = 10 if (head[5] & 0x10) else 0
            cand = 10 + tag_sz + footer_sz
            if 10 <= cand <= fsize:
                audio_offset = cand

    tmp_path = aac_path.with_name(f"{aac_path.name}.__arttmp__")
    try:
        with open(aac_path, "rb") as src_f, open(tmp_path, "wb") as dst_f:
            dst_f.write(id3_data)
            src_f.seek(audio_offset)
            shutil.copyfileobj(src_f, dst_f, length=1024 * 1024)
        os.replace(str(tmp_path), str(aac_path))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass


def _inject_wv_ape_covers(wv_path: Path, covers: List[dict]) -> None:
    """Merge APEv2 cover art items cleanly into a WavPack (.wv) file's trailing APEv2 tag."""
    if not covers:
        return

    with open(wv_path, "r+b") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        kept_items: List[bytes] = []
        tag_start = file_size

        if file_size >= 32:
            f.seek(file_size - 32)
            footer = f.read(32)
            if footer[:8] == b"APETAGEX":
                ver, tsize, icount, flags, _ = struct.unpack("<IIIIQ", footer[8:32])
                if ver == 2000 and 32 <= tsize <= file_size:
                    items_start = file_size - tsize
                    items_end = file_size - 32
                    tag_start = items_start
                    if (flags & (1 << 31)) and items_start >= 32:
                        f.seek(items_start - 32)
                        if f.read(8) == b"APETAGEX":
                            tag_start = items_start - 32
                    f.seek(items_start)
                    items_blob = f.read(items_end - items_start)
                    p = 0
                    for _ in range(icount):
                        if p + 8 > len(items_blob):
                            break
                        vlen, iflags = struct.unpack_from("<II", items_blob, p)
                        p += 8
                        nul = items_blob.find(b"\x00", p)
                        if nul < 0 or nul + 1 + vlen > len(items_blob):
                            break
                        key_b = items_blob[p:nul]
                        val_b = items_blob[nul + 1:nul + 1 + vlen]
                        p = nul + 1 + vlen
                        if not key_b.decode("latin-1", errors="ignore").lower().startswith("cover art"):
                            kept_items.append(struct.pack("<II", vlen, iflags) + key_b + b"\x00" + val_b)

        used_keys: set[str] = set()
        for i, cov in enumerate(covers):
            ptype = int(cov.get("pic_type", 3 if i == 0 else 0))
            if ptype == 3 and "Cover Art (Front)" not in used_keys:
                key_name = "Cover Art (Front)"
            elif ptype == 4 and "Cover Art (Back)" not in used_keys:
                key_name = "Cover Art (Back)"
            elif "Cover Art (Front)" not in used_keys:
                key_name = "Cover Art (Front)"
            elif "Cover Art (Other)" not in used_keys:
                key_name = "Cover Art (Other)"
            else:
                continue
            used_keys.add(key_name)
            fname = f"cover{cov['ext']}".encode("ascii")
            val_b = fname + b"\x00" + cov["data"]
            kept_items.append(struct.pack("<II", len(val_b), 2) + key_name.encode("ascii") + b"\x00" + val_b)

        all_items = b"".join(kept_items)
        new_tsize = len(all_items) + 32
        new_count = len(kept_items)
        hdr = b"APETAGEX" + struct.pack("<IIIIQ", 2000, new_tsize, new_count, (1 << 31) | (1 << 29), 0)
        ftr = b"APETAGEX" + struct.pack("<IIIIQ", 2000, new_tsize, new_count, (1 << 31), 0)

        f.seek(tag_start)
        f.write(hdr + all_items + ftr)
        f.truncate()
        f.flush()


def _apply_post_mux_cover_art(
    src: Path,
    dst: Path,
    ext: str,
    pics: Optional[List[dict]] = None,
    tags: Optional[dict[str, str]] = None,
) -> bool:
    """Inject embedded cover art into formats whose FFmpeg muxers drop artwork (.wav/.wma/.aac/.wv)."""
    ext = ext.lower()
    if ext not in _POST_INJECT_EXTS:
        return False

    if pics is None or tags is None:
        pics, tags = _probe_cover_and_tags(src)
    if not pics:
        return False

    # Fast lossless path for WAV -> WAV: copy the original RIFF id3 chunk verbatim when covers are JPEG/PNG.
    if (
        ext == ".wav"
        and src.suffix.lower() == ".wav"
        and all((not p.get("is_attachment")) and p.get("codec_name") in _DIRECT_COPY_PIC_CODECS for p in pics)
    ):
        raw_id3 = _read_wav_id3_chunk(src)
        if raw_id3:
            _inject_wav_id3_chunk(dst, raw_id3)
            logging.info(f"Preserved raw RIFF id3 chunk (with cover art) in {dst.name}")
            return True

    with tempfile.TemporaryDirectory(prefix="ac432_art_") as art_tmp:
        covers = _extract_cover_images(src, pics, Path(art_tmp))
        if not covers:
            return False

        if ext == ".wav":
            id3_bytes = _build_id3v23_tag(covers, tags)
            _inject_wav_id3_chunk(dst, id3_bytes)
        elif ext == ".wma":
            _inject_wma_covers(dst, covers)
        elif ext == ".aac":
            id3_bytes = _build_id3v23_tag(covers, tags)
            _inject_aac_id3(dst, id3_bytes)
        elif ext == ".wv":
            _inject_wv_ape_covers(dst, covers)
        else:
            return False

    logging.info(f"Preserved cover art ({len(covers)} image(s)) in {dst.name}")
    return True


def export_audio_with_source_cover(
    audio_src: Path,
    meta_src: Path,
    dst: Path,
    codec_args: List[str],
    *,
    extra_audio_args: Optional[List[str]] = None,
) -> None:
    """Export processed audio (e.g. a temp WAV from stemtool) while keeping meta_src's tags & cover art."""
    ext = dst.suffix.lower()
    src_ext = meta_src.suffix.lower()
    extra = list(extra_audio_args or [])
    pics, src_tags = _probe_cover_and_tags(meta_src) if meta_src.is_file() else ([], {})

    def _run_cmd(cmd: List[str]):
        return _popen_run(cmd, capture_output=True, text=False)

    meta_args = (
        ["-map_metadata", "1:s:a:0", "-map_metadata", "1"]
        if (src_ext in _OGG_PIC_EXTS and ext not in _OGG_PIC_EXTS)
        else ["-map_metadata", "1"]
    )
    tag_args: List[str] = []
    if ext == ".mp3":
        tag_args = ["-id3v2_version", "3"]
    elif ext in {".aif", ".aiff", ".aifc"}:
        tag_args = ["-write_id3v2", "1", "-id3v2_version", "3"]

    plain_cmd = (
        [_FFMPEG, "-y", "-i", str(audio_src), "-i", str(meta_src), "-map", "0:a:0"]
        + meta_args + tag_args + extra + list(codec_args) + [str(dst)]
    )

    succeeded = False
    with tempfile.TemporaryDirectory(prefix="ac432_exp_") as art_tmp:
        art_dir = Path(art_tmp)
        if pics and ext in _NATIVE_PIC_EXTS:
            if all(not p.get("is_attachment") for p in pics):
                pic_maps: List[str] = []
                pic_codecs: List[str] = []
                for i, p in enumerate(pics):
                    pic_maps += ["-map", f"1:{p['index']}"]
                    if p.get("codec_name") in _DIRECT_COPY_PIC_CODECS:
                        pic_codecs += [f"-c:v:{i}", "copy"]
                    else:
                        pic_codecs += [f"-c:v:{i}", "mjpeg", "-q:v", "2"]
                cmd = (
                    [_FFMPEG, "-y", "-i", str(audio_src), "-i", str(meta_src), "-map", "0:a:0"]
                    + pic_maps + meta_args + pic_codecs
                    + ["-disposition:v", "attached_pic", "-metadata:s:v:0", "comment=Cover (front)"]
                    + tag_args + extra + list(codec_args) + [str(dst)]
                )
                succeeded = _run_cmd(cmd).returncode == 0
            else:
                covers = _extract_cover_images(meta_src, pics, art_dir)
                if covers:
                    extra_in: List[str] = []
                    pic_maps = []
                    for k, cov in enumerate(covers, start=2):
                        extra_in += ["-i", str(cov["path"])]
                        pic_maps += ["-map", f"{k}:v:0"]
                    cmd = (
                        [_FFMPEG, "-y", "-i", str(audio_src), "-i", str(meta_src)] + extra_in
                        + ["-map", "0:a:0"] + pic_maps + meta_args
                        + ["-c:v", "copy", "-disposition:v", "attached_pic", "-metadata:s:v:0", "comment=Cover (front)"]
                        + tag_args + extra + list(codec_args) + [str(dst)]
                    )
                    succeeded = _run_cmd(cmd).returncode == 0
        elif pics and ext in _OGG_PIC_EXTS:
            covers = _extract_cover_images(meta_src, pics, art_dir, max_count=1)
            if covers:
                meta_file = art_dir / "cover.ffmeta"
                _write_ffmetadata_picture(covers[0], meta_file)
                cmd = (
                    [_FFMPEG, "-y", "-i", str(audio_src), "-i", str(meta_src), "-f", "ffmetadata", "-i", str(meta_file),
                     "-map", "0:a:0",
                     "-map_metadata:s:a:0", "1:g",
                     "-map_metadata:s:a:0", "1:s:a:0",
                     "-map_metadata:s:a:0", "2"]
                    + extra + list(codec_args) + [str(dst)]
                )
                succeeded = _run_cmd(cmd).returncode == 0
        elif pics and ext in _MKA_PIC_EXTS:
            covers = _extract_cover_images(meta_src, pics, art_dir)
            if covers:
                att_args: List[str] = []
                for i, cov in enumerate(covers):
                    fname = f"cover{cov['ext']}" if i == 0 else f"cover_{i}{cov['ext']}"
                    att_args += [
                        "-attach", str(cov["path"]),
                        f"-metadata:s:t:{i}", f"mimetype={cov['mime']}",
                        f"-metadata:s:t:{i}", f"filename={fname}",
                    ]
                cmd = (
                    [_FFMPEG, "-y", "-i", str(audio_src), "-i", str(meta_src), "-map", "0:a:0"]
                    + meta_args + att_args + extra + list(codec_args) + [str(dst)]
                )
                succeeded = _run_cmd(cmd).returncode == 0

    if not succeeded:
        proc = _run_cmd(plain_cmd)
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, _FFMPEG, stderr=_clean_ffmpeg_err(proc.stderr or b""))

    if pics and ext in _POST_INJECT_EXTS:
        try:
            _apply_post_mux_cover_art(meta_src, dst, ext, pics=pics, tags=src_tags)
        except Exception as e_art:
            logging.warning(f"Export succeeded for {dst.name}, but cover art injection failed: {e_art}")


# Methods for the 440→432 Hz shift, in GUI-label form.
METHOD_LABELS = {
    "auto": "Auto (fast & exact 432 Hz)",
    "atempo": "Fast (atempo)",
    "rubberband": "Quality (Rubber Band)",
    "pure": "Purist (slower tempo, audio only)",
}

_FFMPEG_FILTERS_CACHE: Optional[set] = None


def _ffmpeg_has_filter(name: str) -> bool:
    """True when the resolved ffmpeg build exposes the given filter."""
    global _FFMPEG_FILTERS_CACHE
    if _FFMPEG_FILTERS_CACHE is None:
        proc = _popen_run([_FFMPEG, "-hide_banner", "-filters"],
                          capture_output=True, text=True, errors="ignore")
        if proc.returncode != 0 or not proc.stdout:
            logging.warning("Could not list ffmpeg filters; assuming optional filters are missing.")
            return False
        # Filter lines look like " T.C rubberband   Apply Rubber Band ..." — name is token 2.
        _FFMPEG_FILTERS_CACHE = {ln.split()[1] for ln in str(proc.stdout).splitlines() if len(ln.split()) >= 2}
    return name in _FFMPEG_FILTERS_CACHE


def _resolve_method(method: str, has_real_video: bool = False) -> str:
    # Real video streams are copied at 1.0x speed, so "pure" (+1.85% audio length)
    # would desync audio from video by ~2 minutes on a feature film.
    if has_real_video and method == "pure":
        logging.warning("Method 'pure' stretches audio (+1.85%) and would desync video; using duration-preserving 'atempo'.")
        return "atempo"
    if method != "auto":
        return method
    # Auto uses asetrate+atempo+aresample: exact 432.00 Hz harmonic lock, exact L/R phase,
    # and 5x–20x faster than Rubber Band on both music and videos. Rubber Band remains
    # explicitly selectable in the Method dropdown.
    return "atempo"


def _audio_filter_chain(original_sr: int, target_sr: int, method: str) -> str:
    ratio = 432 / 440
    if method == "pure":
        # Turntable-style: pitch and speed drop together. No time-stretch DSP at all
        # (zero artifacts), at the cost of +1.85% duration.
        return f"asetrate={original_sr}*{ratio:.8f},aresample={target_sr}"
    if method == "rubberband":
        # Phase-vocoder shift with channels analysed together (keeps the stereo image).
        return f"rubberband=pitch={ratio:.8f}:channels=together"
    # Exact-pitch duration-preserving WSOLA shift: 432.00 Hz harmonic accuracy & 15x–20x faster.
    return f"asetrate={original_sr}*{ratio:.8f},atempo={1/ratio:.8f},aresample={target_sr}"


def _build_audio_filter_args(
    audio_streams: List[dict],
    default_sr: int,
    target_sr: int,
    method: str,
    dst_ext: str,
) -> List[str]:
    """Build FFmpeg audio filter arguments, handling multi-track files with mixed sample rates."""
    ext_l = dst_ext.lower()

    def _norm_target_sr(sr: int) -> int:
        if ext_l == ".opus" and sr not in _OPUS_SAMPLE_RATES:
            return 48000
        return sr

    if len(audio_streams) > 1:
        rates = [int(s.get("sample_rate") or default_sr) for s in audio_streams]
        if len(set(rates)) > 1:
            args: List[str] = []
            for i, sr in enumerate(rates):
                args += [f"-filter:a:{i}", _audio_filter_chain(sr, _norm_target_sr(sr), method)]
            return args
        sr0 = rates[0]
        return ["-filter:a", _audio_filter_chain(sr0, _norm_target_sr(sr0), method)]

    sr0 = int(audio_streams[0].get("sample_rate") or default_sr) if audio_streams else default_sr
    return ["-filter:a", _audio_filter_chain(sr0, _norm_target_sr(target_sr), method)]


def convert_to_432(
        src: Path,
        dst: Path,
        original_sr: int,
        target_sr: int,
        original_bitrate_bps: Optional[int],
        *,
        has_real_video: bool = False,
        has_attached_pic: bool = False,
        method: str = "auto",
        ffmpeg_threads: Optional[int] = None,
        cancel_event: Optional[threading.Event] = None,
) -> None:
    """Pitch audio from the 440 Hz to the 432 Hz reference.

    Methods (see _audio_filter_chain): "auto" / "atempo" (fast & exact 432 Hz, duration
    preserved), "rubberband" (phase vocoder, duration preserved), "pure" (turntable-style,
    zero DSP artifacts, +1.85% duration, audio-only).

    - For videos: copies video + subtitle streams (keeps original timing/sync) and re-encodes audio only.
    - For audio: converts audio and preserves cover art where possible.
    """
    resolved = _resolve_method(method, has_real_video=has_real_video)
    logging.info(f"Converting {src} to {dst} with original SR {original_sr}, target SR {target_sr} "
                 f"(method: {resolved})")
    dst.parent.mkdir(parents=True, exist_ok=True)

    thread_args: List[str] = []
    if ffmpeg_threads is not None and ffmpeg_threads > 0:
        t_str = str(int(ffmpeg_threads))
        thread_args = ["-threads", t_str, "-filter_threads", t_str]

    def _run(cmd_list: List[str]):
        logging.debug(f"Executing ffmpeg command: {' '.join(cmd_list)}")
        if cancel_event is not None:
            return _popen_run(cmd_list, capture_output=True, text=False, cancel_event=cancel_event)
        return _popen_run(cmd_list, capture_output=True, text=False)

    def _adjust_bitrate_in_options(
        codec_options: List[str],
        orig_bps: Optional[int],
        *,
        channels: int = 0,
    ) -> List[str]:
        adjusted_options = list(codec_options)
        try:
            c_a_idx = adjusted_options.index("-c:a")
            codec_name = adjusted_options[c_a_idx + 1] if c_a_idx + 1 < len(adjusted_options) else ""
        except ValueError:
            codec_name = ""

        try:
            b_a_idx = adjusted_options.index("-b:a")
            if b_a_idx + 1 < len(adjusted_options):
                target_br_str = adjusted_options[b_a_idx + 1]
                target_bps = -1
                if target_br_str.lower().endswith("k"):
                    target_bps = int(target_br_str[:-1]) * 1000
                elif target_br_str.isdigit():
                    target_bps = int(target_br_str)

                # Native FFmpeg AAC 'twoloop' spins 4x–9x slower when asked for >128 kbps/ch
                # on mono/stereo with lower SNR; capping stereo at 256k and mono at 128k is
                # both much faster and higher quality. For 5.1/7.1 surround, use fast coder (~2x faster).
                if codec_name == "aac" and target_bps != -1:
                    if channels == 1 and target_bps > 128_000:
                        target_bps = 128_000
                        adjusted_options[b_a_idx + 1] = "128k"
                    elif channels == 2 and target_bps > 256_000:
                        target_bps = 256_000
                        adjusted_options[b_a_idx + 1] = "256k"
                    elif channels >= 5:
                        if target_bps < 384_000 and (orig_bps is None or orig_bps >= 384_000):
                            target_bps = 384_000
                            adjusted_options[b_a_idx + 1] = "384k"
                        if "-aac_coder" not in adjusted_options:
                            adjusted_options += ["-aac_coder", "fast"]

                # Only lower the target bitrate to match a lower-quality source.
                # Below 32 kbps keep the preset instead of producing degenerate values like "0k".
                if orig_bps is not None and target_bps != -1 and 32000 <= orig_bps < target_bps:
                    adjusted_options[b_a_idx + 1] = f"{orig_bps // 1000}k"
                    logging.info(
                        f"Adjusting target bitrate from {target_br_str} to original {adjusted_options[b_a_idx + 1]} for {src.name}"
                    )
        except (ValueError, IndexError):
            pass
        return adjusted_options

    ext = dst.suffix.lower()
    src_ext = src.suffix.lower()
    is_video_container = ext in VIDEO_CONTAINER_EXTS

    detailed = _probe_detailed_info(src) if src.is_file() else {}
    audio_streams: List[dict] = list(detailed.get("audio_streams") or [])
    primary_audio: Optional[dict] = audio_streams[0] if audio_streams else None
    primary_channels = int(primary_audio.get("channels") or 0) if primary_audio else 0

    pics: List[dict] = []
    src_tags: dict[str, str] = {}
    if (not has_real_video) and has_attached_pic:
        pics = [dict(p) for p in detailed.get("pics", [])]
        src_tags = dict(detailed.get("tags", {}))

    def _select_hq_codec() -> List[str]:
        if ext in {".wav", ".aif", ".aiff", ".aifc"}:
            return _pcm_codec_for_source(ext, primary_audio)
        # Keep Dolby Digital AC3/EAC3 movie tracks as AC3 (~5x faster than AAC with equal SNR & 5.1 passthrough).
        if (
            has_real_video
            and ext in {".mkv", ".mp4", ".m4v", ".ts", ".m2ts", ".mts"}
            and primary_audio is not None
            and primary_audio.get("codec_name") in {"ac3", "eac3"}
        ):
            return ["-c:a", "ac3", "-b:a", "448k" if primary_channels >= 5 else "256k"]
        return _codec_for_ext(ext, safe=False)

    def _audio_meta_args() -> List[str]:
        # Ogg/Opus stores tags on audio stream 0:s:a:0 instead of global 0:g.
        if src_ext in _OGG_PIC_EXTS and ext not in _OGG_PIC_EXTS:
            return ["-map_metadata", "0:s:a:0", "-map_metadata", "0"]
        return ["-map_metadata", "0"]

    def _container_tag_args() -> List[str]:
        if ext == ".mp3":
            return ["-id3v2_version", "3"]
        if ext in {".aif", ".aiff", ".aifc"}:
            return ["-write_id3v2", "1", "-id3v2_version", "3"]
        return []

    def _attempt(filter_args: List[str]) -> Tuple[bool, str]:
        with tempfile.TemporaryDirectory(prefix="ac432_art_") as art_tmp:
            art_dir = Path(art_tmp)
            # Build base command (mapping/stream copy strategy)
            used_inline_cover = False
            can_retry_transcode_cover = False
            audio_only_base: Optional[List[str]] = None
            transcode_cover_base: Optional[List[str]] = None
            ff_head = [_FFMPEG, "-y"] + thread_args

            if has_real_video and is_video_container:
                # Preserve everything we can (subtitles, attachments, chapters, metadata), re-encode audio.
                if ext == ".mkv":
                    map_args = ["-map", "0", "-map_metadata", "0", "-map_chapters", "0", "-copy_unknown"]
                    stream_copy_args = ["-c", "copy"]
                else:
                    # Safer mapping for non-MKV containers (some don't support attachments)
                    map_args = [
                        "-map", "0:v?", "-map", "0:a?", "-map", "0:s?", "-map", "0:d?",
                        "-map_metadata", "0", "-map_chapters", "0",
                    ]
                    stream_copy_args = ["-c:v", "copy", "-c:s", "copy", "-c:d", "copy"]
                base_cmd_list = ff_head + ["-i", str(src)] + map_args + stream_copy_args + filter_args
            else:
                meta_args = _audio_meta_args()
                tag_args = _container_tag_args()
                audio_only_base = ff_head + ["-i", str(src), "-map", "0:a?"] + meta_args + tag_args + filter_args
                base_cmd_list = audio_only_base

                if (not has_real_video) and pics:
                    if ext in _NATIVE_PIC_EXTS:
                        # Native attached_pic containers (.mp3, .m4a, .m4b, audio-only .mp4, .flac, .aif/.aiff/.aifc)
                        if all(not p.get("is_attachment") for p in pics):
                            pic_maps: List[str] = []
                            pic_codecs: List[str] = []
                            pic_transcode_codecs: List[str] = []
                            pic_meta: List[str] = []
                            has_copied_pic = False
                            for i, p in enumerate(pics):
                                pic_maps += ["-map", f"0:{p['index']}"]
                                if p.get("codec_name") in _DIRECT_COPY_PIC_CODECS:
                                    pic_codecs += [f"-c:v:{i}", "copy"]
                                    has_copied_pic = True
                                else:
                                    # Convert WebP/BMP/GIF/TIFF covers to standard JPEG (fixes M4A crash & Explorer display).
                                    pic_codecs += [f"-c:v:{i}", "mjpeg", "-q:v", "2"]
                                pic_transcode_codecs += [f"-c:v:{i}", "mjpeg", "-q:v", "2"]
                                if i == 0 and (not p.get("comment") or p.get("comment", "").strip().lower() == "other"):
                                    pic_meta += ["-metadata:s:v:0", "comment=Cover (front)"]
                            base_cmd_list = (
                                ff_head + ["-i", str(src), "-map", "0:a?"]
                                + pic_maps + meta_args + pic_codecs + ["-disposition:v", "attached_pic"]
                                + pic_meta + tag_args + filter_args
                            )
                            used_inline_cover = True
                            if has_copied_pic:
                                can_retry_transcode_cover = True
                                transcode_cover_base = (
                                    ff_head + ["-i", str(src), "-map", "0:a?"]
                                    + pic_maps + meta_args + pic_transcode_codecs + ["-disposition:v", "attached_pic"]
                                    + pic_meta + tag_args + filter_args
                                )
                        else:
                            # Attachment-sourced covers (e.g. .mka -> .mp3/.m4a/.flac): extract and attach as input(s).
                            covers = _extract_cover_images(src, pics, art_dir)
                            if covers:
                                extra_in: List[str] = []
                                pic_maps = []
                                for k, cov in enumerate(covers, start=1):
                                    extra_in += ["-i", str(cov["path"])]
                                    pic_maps += ["-map", f"{k}:v:0"]
                                base_cmd_list = (
                                    ff_head + ["-i", str(src)] + extra_in
                                    + ["-map", "0:a?"] + pic_maps + meta_args
                                    + ["-c:v", "copy", "-disposition:v", "attached_pic"]
                                    + ["-metadata:s:v:0", "comment=Cover (front)"]
                                    + tag_args + filter_args
                                )
                                used_inline_cover = True

                    elif ext in _OGG_PIC_EXTS:
                        # Ogg/Oga/Opus: embed primary front cover via METADATA_BLOCK_PICTURE in an ffmetadata file.
                        covers = _extract_cover_images(src, pics, art_dir, max_count=1)
                        if covers:
                            meta_file = art_dir / "cover.ffmeta"
                            _write_ffmetadata_picture(covers[0], meta_file)
                            base_cmd_list = (
                                ff_head + [
                                    "-i", str(src), "-f", "ffmetadata", "-i", str(meta_file),
                                    "-map", "0:a?",
                                    "-map_metadata:s:a:0", "0:g",
                                    "-map_metadata:s:a:0", "0:s:a:0",
                                    "-map_metadata:s:a:0", "1",
                                ] + filter_args
                            )
                            used_inline_cover = True

                    elif ext in _MKA_PIC_EXTS:
                        # Matroska audio (.mka / audio-only .mkv): embed covers as Matroska attachments.
                        covers = _extract_cover_images(src, pics, art_dir)
                        if covers:
                            att_args: List[str] = []
                            for i, cov in enumerate(covers):
                                fname = f"cover{cov['ext']}" if i == 0 else f"cover_{i}{cov['ext']}"
                                att_args += [
                                    "-attach", str(cov["path"]),
                                    f"-metadata:s:t:{i}", f"mimetype={cov['mime']}",
                                    f"-metadata:s:t:{i}", f"filename={fname}",
                                ]
                            base_cmd_list = (
                                ff_head + ["-i", str(src), "-map", "0:a?"]
                                + meta_args + att_args + filter_args
                            )
                            used_inline_cover = True

            errors: List[str] = []

            # Try HQ first
            hq_options = _adjust_bitrate_in_options(_select_hq_codec(), original_bitrate_bps, channels=primary_channels)
            proc = _run(base_cmd_list + hq_options + [str(dst)])
            if proc.returncode == 0:
                logging.info(f"Successfully converted {src.name} (HQ settings) to {dst.name}")
                return True, ""
            if cancel_event is not None and cancel_event.is_set():
                return False, "Cancelled"

            hq_stderr_cleaned = _clean_ffmpeg_err(proc.stderr) if proc.stderr is not None else "(no ffmpeg stderr captured)"
            errors.append(f"HQ error:\n{hq_stderr_cleaned}")

            # Subtitle fallback for MP4/MOV when "copy" isn't supported for the subtitle codec
            if has_real_video and is_video_container and ext in {".mp4", ".m4v", ".mov"}:
                err_blob = proc.stderr or b""
                err_lower = err_blob.lower() if isinstance(err_blob, (bytes, bytearray)) else str(err_blob).lower()
                if ("subtitle" in err_lower) and (
                        "codec" in err_lower or "not supported" in err_lower or "could not write header" in err_lower
                ):
                    logging.warning(f"Subtitle copy unsupported for {dst.name}. Retrying with mov_text subtitles.")
                    proc_sub = _run(base_cmd_list + ["-c:s", "mov_text"] + hq_options + [str(dst)])
                    if proc_sub.returncode == 0:
                        logging.info(f"Successfully converted {src.name} (HQ + mov_text subs) to {dst.name}")
                        return True, ""
                    if cancel_event is not None and cancel_event.is_set():
                        return False, "Cancelled"

            logging.warning(f"HQ conversion failed for {src.name}. Retrying with safe settings. Error:\n{hq_stderr_cleaned}")
            safe_options = _adjust_bitrate_in_options(_codec_for_ext(ext, safe=True), original_bitrate_bps, channels=primary_channels)
            proc_safe = _run(base_cmd_list + safe_options + [str(dst)])
            if proc_safe.returncode == 0:
                logging.info(f"Successfully converted {src.name} (Safe preset) to {dst.name}")
                return True, ""
            if cancel_event is not None and cancel_event.is_set():
                return False, "Cancelled"

            safe_stderr_cleaned = _clean_ffmpeg_err(proc_safe.stderr) if proc_safe.stderr is not None \
                else "(no ffmpeg stderr captured)"
            errors.append(f"Safe error:\n{safe_stderr_cleaned}")

            # Cover-art fallbacks: never fail an audio conversion because of an odd/corrupt thumbnail.
            if used_inline_cover and can_retry_transcode_cover and transcode_cover_base is not None:
                logging.warning(f"Retrying {src.name} with cover art re-encoded to standard JPEG.")
                for label, opts in (("HQ + JPEG cover", hq_options), ("Safe + JPEG cover", safe_options)):
                    proc_tc = _run(transcode_cover_base + opts + [str(dst)])
                    if proc_tc.returncode == 0:
                        logging.info(f"Successfully converted {src.name} ({label}) to {dst.name}")
                        return True, ""
                    if cancel_event is not None and cancel_event.is_set():
                        return False, "Cancelled"

            if used_inline_cover and audio_only_base is not None:
                logging.warning(f"Cover art mapping failed for {src.name}; retrying audio-only without cover art.")
                for label, opts in (("HQ audio-only fallback", hq_options), ("Safe audio-only fallback", safe_options)):
                    proc_ao = _run(audio_only_base + opts + [str(dst)])
                    if proc_ao.returncode == 0:
                        logging.info(f"Successfully converted {src.name} ({label}) to {dst.name}")
                        return True, ""
                    if cancel_event is not None and cancel_event.is_set():
                        return False, "Cancelled"

            return False, "\n".join(errors)

    ok, error_text = _attempt(_build_audio_filter_args(audio_streams, original_sr, target_sr, resolved, ext))
    if not ok and resolved == "rubberband" and not (cancel_event is not None and cancel_event.is_set()):
        # Rubber Band can still fail on exotic inputs; degrade gracefully to atempo.
        logging.warning(f"Rubber Band failed for {src.name}; falling back to asetrate+atempo. Error:\n{error_text}")
        ok, error_text_fb = _attempt(_build_audio_filter_args(audio_streams, original_sr, target_sr, "atempo", ext))
        error_text = error_text + "\n" + error_text_fb
    if not ok:
        raise subprocess.CalledProcessError(1, _FFMPEG, stderr=error_text)

    # Post-mux cover art injection for containers whose FFmpeg muxers cannot write artwork (.wav/.wma/.aac/.wv).
    if (not has_real_video) and pics and ext in _POST_INJECT_EXTS:
        try:
            _apply_post_mux_cover_art(src, dst, ext, pics=pics, tags=src_tags)
        except Exception as e_art:
            logging.warning(f"Converted audio succeeded for {dst.name}, but cover art injection failed: {e_art}")

# =============================================================================
# 3.  GUI and Drag‑and‑drop
# =============================================================================
try:
    import tkinter as _tk
    from tkinter import filedialog as _filedialog, messagebox as _messagebox, ttk as _ttk
except (ModuleNotFoundError, ImportError):
    _tk = _filedialog = _messagebox = _ttk = None

if _tk is not None:
    try:
        from tkinterdnd2 import DND_FILES as _DND_FILES, TkinterDnD as _TkDnD
    except (ModuleNotFoundError, ImportError):
        _TkDnD = None
        _DND_FILES = "Files"
else:
    _TkDnD = None
    _DND_FILES = "Files"


def _parse_drop_paths(data: str) -> List[Path]:
    """Parse TkDND drop payload into existing Path(s), supporting braced multi-file lists and spaces."""
    if not data:
        return []
    raw = data.strip()
    if not raw:
        return []

    # Fast path: a single path (optionally wrapped in one pair of braces or quotes), even with spaces.
    single = raw
    if (single.startswith("{") and single.endswith("}") and "{" not in single[1:-1] and "}" not in single[1:-1]):
        single = single[1:-1].strip()
    elif (single.startswith('"') and single.endswith('"') and '"' not in single[1:-1]):
        single = single[1:-1].strip()
    if single and "\n" not in single and Path(single).exists():
        return [Path(single)]

    # Tokenize Tk/Tcl list syntax: {path with spaces} plain_path ...
    tokens: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            break
        if raw[i] == "{":
            end = raw.find("}", i + 1)
            if end == -1:
                tokens.append(raw[i + 1:].strip())
                break
            tokens.append(raw[i + 1:end].strip())
            i = end + 1
        elif raw[i] == '"':
            end = raw.find('"', i + 1)
            if end == -1:
                tokens.append(raw[i + 1:].strip())
                break
            tokens.append(raw[i + 1:end].strip())
            i = end + 1
        else:
            start = i
            while i < n and not raw[i].isspace():
                i += 1
            tokens.append(raw[start:i].strip())

    out: List[Path] = []
    seen: set[str] = set()
    for tok in tokens:
        if not tok:
            continue
        p = Path(tok)
        if p.exists():
            key = str(p.resolve()).lower() if os.name == "nt" else str(p.resolve())
            if key not in seen:
                seen.add(key)
                out.append(p)
        else:
            logging.warning(f"Parsed drop token '{tok}' does not exist as a path.")
    return out


def _parse_drop_data(data: str) -> Optional[Path]:
    paths = _parse_drop_paths(data)
    return paths[0] if paths else None


def _disambiguate_output_paths(pairs: List[Tuple[Path, Path]]) -> List[Tuple[Path, Path]]:
    """Prevent parallel workers from clobbering the same destination file (e.g. song.mp3 + song.ape)."""
    def _key(p: Path) -> str:
        s = str(p.resolve()) if p.is_absolute() else str(p)
        return s.lower() if os.name == "nt" else s

    counts: dict[str, int] = {}
    for _, dst in pairs:
        k = _key(dst)
        counts[k] = counts.get(k, 0) + 1

    if all(v == 1 for v in counts.values()):
        return list(pairs)

    used: set[str] = set()
    resolved_pairs: List[Tuple[Path, Path]] = []
    for src, dst in pairs:
        k = _key(dst)
        if counts[k] == 1 and k not in used:
            used.add(k)
            resolved_pairs.append((src, dst))
            continue

        ext_tag = src.suffix.lstrip(".").lower() or "src"
        stem_base = dst.stem
        if stem_base.lower().endswith("_432"):
            cand_name = f"{stem_base[:-4]}_{ext_tag}_432{dst.suffix}"
        else:
            cand_name = f"{stem_base}_{ext_tag}{dst.suffix}"
        cand = dst.with_name(cand_name)
        idx = 2
        while _key(cand) in used or (_key(cand) in counts and _key(cand) != k):
            if stem_base.lower().endswith("_432"):
                cand = dst.with_name(f"{stem_base[:-4]}_{ext_tag}_{idx}_432{dst.suffix}")
            else:
                cand = dst.with_name(f"{stem_base}_{ext_tag}_{idx}{dst.suffix}")
            idx += 1
        used.add(_key(cand))
        resolved_pairs.append((src, cand))
    return resolved_pairs


_SETTINGS_FILE = "app_settings.json"


def _settings_base_dir() -> Path:
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent


def _load_run_settings(base_dir: Optional[Path] = None) -> dict:
    """Remembered last-used locations; corrupt or missing file yields {}."""
    try:
        p = (base_dir or _settings_base_dir()) / _SETTINGS_FILE
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception as e:
        logging.debug(f"Could not load settings: {e}")
    return {}


def _save_run_settings(data: dict, base_dir: Optional[Path] = None) -> None:
    try:
        base = base_dir or _settings_base_dir()
        base.mkdir(parents=True, exist_ok=True)
        (base / _SETTINGS_FILE).write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception as e:
        logging.warning(f"Could not save settings: {e}")


if _tk is not None and _messagebox is not None and _filedialog is not None and _ttk is not None:
    class _ConverterGUI:
        def __init__(self, root: "_tk.Tk", args: argparse.Namespace) -> None:
            self.root = root
            self.args = args
            root.title("Batch 432 Hz Converter")
            root.resizable(False, False)
            self.src: Optional[Path] = None
            self.dst_base: Optional[Path] = None
            self._dropped_files: Optional[List[Path]] = None
            self._dropped_label: Optional[str] = None
            self.thread: Optional[threading.Thread] = None
            self._cancel_event = threading.Event()
            self._run_settings: dict = {}
            self._final_message: Optional[Tuple[str, str]] = None  # (level, text); set by worker, shown by _poll
            self._settings = _load_run_settings()
            self._build()
            self._apply_initial_args()
            self._restore_last_locations()

        def _build(self):
            pad = {"padx": 10, "pady": 4}
            f_src = _ttk.Frame(self.root)
            f_src.grid(row=0, column=0, sticky="ew", **pad)
            _ttk.Label(f_src, text="Source ▶").pack(side="left")
            self.var_src = _tk.StringVar()
            self.entry_src = _ttk.Entry(f_src, textvariable=self.var_src, width=48)
            self.entry_src.pack(side="left", fill="x", expand=True, padx=(5, 0))
            _ttk.Button(f_src, text="Folder…", command=self._browse_src_folder).pack(side="left", padx=(5, 0))
            _ttk.Button(f_src, text="File…", command=self._browse_src_file).pack(side="left", padx=(5, 0))

            if _TkDnD is not None and hasattr(self.entry_src, 'drop_target_register'):
                self.entry_src.drop_target_register(_DND_FILES)
                self.entry_src.dnd_bind('<<Drop>>', self._ondrop_src)

            f_out = _ttk.Frame(self.root)
            f_out.grid(row=1, column=0, sticky="ew", **pad)
            _ttk.Label(f_out, text="Output ▶").pack(side="left")
            self.var_out = _tk.StringVar()
            self.entry_out = _ttk.Entry(f_out, textvariable=self.var_out, width=48)
            self.entry_out.pack(side="left", fill="x", expand=True, padx=(5, 0))
            self.btn_out = _ttk.Button(f_out, text="Browse…", command=self._browse_out)
            self.btn_out.pack(side="left", padx=(5, 0))
            self.btn_open_out = _ttk.Button(f_out, text="Open", command=self._open_output_folder, state="disabled")
            self.btn_open_out.pack(side="left", padx=(5, 0))

            f_opt = _ttk.Frame(self.root)
            f_opt.grid(row=2, column=0, sticky="w", **pad)
            self.rec = _tk.BooleanVar(
                value=True if getattr(self.args, "recursive", None) is None else bool(self.args.recursive)
            )  # default ON (batch folders usually contain subfolders); -R/--no-recursive pre-selects OFF
            self.keep = _tk.BooleanVar(value=self.args.keep)
            self.same_folder = _tk.BooleanVar(value=False)  # default OFF (A: output to *_432Hz)
            self.replace_original = _tk.BooleanVar(value=getattr(self.args, 'replace_original', False))  # replace originals (creates .bak)
            _ttk.Checkbutton(f_opt, text="Recursive", variable=self.rec).pack(side="left")
            self.chk_same = _ttk.Checkbutton(f_opt, text="Output in same folder", variable=self.same_folder,
                                             command=self._auto_set_output)
            self.chk_same.pack(side="left", padx=(10, 0))
            _ttk.Checkbutton(f_opt, text="Replace originals (.bak)", variable=self.replace_original,
                             command=self._on_mode_toggled).pack(side="left", padx=(10, 0))
            _ttk.Checkbutton(f_opt, text="Skip existing", variable=self.keep).pack(side="left", padx=(10, 0))

            f_method = _ttk.Frame(self.root)
            f_method.grid(row=3, column=0, sticky="w", **pad)
            _ttk.Label(f_method, text="Method ▶").pack(side="left")
            self.var_method = _tk.StringVar(value=METHOD_LABELS.get(getattr(self.args, "method", "auto"),
                                                                   METHOD_LABELS["auto"]))
            self.cmb_method = _ttk.Combobox(f_method, textvariable=self.var_method,
                                            values=list(METHOD_LABELS.values()),
                                            state="readonly", width=28)
            self.cmb_method.pack(side="left", padx=(5, 0))

            self.bar = _ttk.Progressbar(self.root, length=420, mode="determinate")
            self.bar.grid(row=4, column=0, **pad)
            f_btn = _ttk.Frame(self.root)
            f_btn.grid(row=5, column=0, **pad)
            self.btn = _ttk.Button(f_btn, text="Start", command=self._start)
            self.btn.pack(side="left")
            self.btn_cancel = _ttk.Button(f_btn, text="Cancel", command=self._cancel, state="disabled")
            self.btn_cancel.pack(side="left", padx=(10, 0))

            self.var_status = _tk.StringVar(value="")
            _ttk.Label(self.root, textvariable=self.var_status).grid(row=6, column=0, **pad)

            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            self._update_mode_ui()

        def _on_mode_toggled(self):
            self._update_mode_ui()
            self._auto_set_output()

        def _update_mode_ui(self):
            # In replace mode the output location is fixed next to each source;
            # grey out the output controls to make that explicit.
            state = "disabled" if self.replace_original.get() else "normal"
            self.chk_same.config(state=state)
            self.entry_out.config(state=state)
            self.btn_out.config(state=state)

        def _cancel(self):
            self._cancel_event.set()
            self.btn_cancel.config(state="disabled")
            self.var_status.set("Cancelling…")
            threading.Thread(target=_terminate_active_processes, daemon=True).start()

        def _on_close(self):
            if self.thread and self.thread.is_alive():
                if not _messagebox.askyesno("Quit?", "Conversion is still in progress.\nQuit anyway?"):
                    return
                self._cancel_event.set()
                _terminate_active_processes()
            self.root.destroy()

        def _apply_initial_args(self):
            if self.args.folder:
                p = Path(self.args.folder).resolve()
                if p.exists():
                    self._set_src(p)
                else:
                    _messagebox.showwarning("Warning",
                                            f"The provided source path does not exist:\n{self.args.folder}")
            if self.args.outdir:
                # If user explicitly supplied output, respect it.
                self._set_out(Path(self.args.outdir).resolve())

        def _browse_src_folder(self):
            d = _filedialog.askdirectory(title="Select Source Folder",
                                         initialdir=self._initial_dir_for_source())
            if d:
                self._set_src(Path(d))

        def _browse_src_file(self):
            f = _filedialog.askopenfilename(
                title="Select Media File",
                initialdir=self._initial_dir_for_source(),
                filetypes=[
                    ("Media files", "*.*"),
                ],
            )
            if f:
                self._set_src(Path(f))

        def _browse_out(self):
            d = _filedialog.askdirectory(title="Select Output Base Folder",
                                         initialdir=self._initial_dir_for_output())
            if d:
                self._set_out(Path(d))

        def _remember(self, key: str, path: Path) -> None:
            try:
                self._settings[key] = str(path)
                _save_run_settings(self._settings)
            except Exception:
                pass

        def _initial_dir_for_source(self) -> Optional[str]:
            p = self._settings.get("last_source")
            if p:
                path = Path(p)
                if path.is_dir():
                    return str(path)
                if path.is_file() and path.parent.is_dir():
                    return str(path.parent)
            out = self._settings.get("last_output")
            if out and Path(out).is_dir():
                return str(out)
            return None

        def _initial_dir_for_output(self) -> Optional[str]:
            out = self._settings.get("last_output")
            if out and Path(out).is_dir():
                return str(out)
            src = self._settings.get("last_source")
            if src and Path(src).is_dir():
                return str(src)
            return None

        def _restore_last_locations(self):
            """Pre-fill Source/Output from the remembered session (CLI args win)."""
            if self.args.folder or self.args.outdir:
                return
            last_src = self._settings.get("last_source")
            # Never auto-restore an already-converted file as the Source — that is
            # how accidental double shifts happen.
            if last_src and not self.src and Path(last_src).exists() \
                    and not _looks_already_converted(Path(last_src)):
                self._set_src(Path(last_src))
            last_out = self._settings.get("last_output")
            if last_out and Path(last_out).is_dir():
                self._set_out(Path(last_out))

        def _ondrop_src(self, event):
            paths = _parse_drop_paths(event.data)
            if not paths:
                return
            if len(paths) == 1:
                self._set_src(paths[0])
                return
            self._dropped_files = [p.resolve() for p in paths]
            parent = self._dropped_files[0].parent
            self.src = parent
            self._dropped_label = f"[{len(self._dropped_files)} files] {parent}"
            self.var_src.set(self._dropped_label)
            self._remember("last_source", parent)
            self._auto_set_output()

        def _set_src(self, p: Path):
            self._dropped_files = None
            self._dropped_label = None
            self.src = p.resolve()
            self.var_src.set(str(self.src))
            self._remember("last_source", self.src)
            # Always auto-update output when source changes (as requested)
            self._auto_set_output()

        def _set_out(self, p: Path):
            self.dst_base = p.resolve()
            self.var_out.set(str(self.dst_base))
            self._remember("last_output", self.dst_base)
            self._update_open_btn()

        def _update_open_btn(self):
            btn = getattr(self, "btn_open_out", None)
            if btn is None:
                return
            if self.dst_base is not None and self.dst_base.is_dir():
                btn.config(state="normal")
            else:
                btn.config(state="disabled")

        def _open_output_folder(self):
            if self.dst_base and self.dst_base.is_dir():
                _open_in_file_manager(self.dst_base)

        def _auto_set_output(self):
            """Auto-set output folder based on current source and the 'Output in same folder' checkbox."""
            if not self.src:
                return
            try:
                # If replacing originals, output base is informational only.
                if getattr(self, 'replace_original', None) is not None and self.replace_original.get():
                    out_dir = self.src if self.src.is_dir() else self.src.parent
                    self._set_out(Path(out_dir))
                    return
                if self.same_folder.get():
                    # Output next to sources; originals remain untouched because we suffix filenames.
                    out_dir = self.src if self.src.is_dir() else self.src.parent
                else:
                    if self.src.is_dir():
                        out_dir = self.src.parent / f"{self.src.name}_432Hz"
                    else:
                        parent = self.src.parent
                        out_dir = parent.parent / f"{parent.name}_432Hz"
                self._set_out(Path(out_dir))
            except Exception as e:
                logging.warning(f"Failed to auto-set output folder: {e}")

        def _selected_method(self) -> str:
            reverse = {label: key for key, label in METHOD_LABELS.items()}
            return reverse.get(self.var_method.get(), "auto")

        def _start(self):
            if self.thread and self.thread.is_alive():
                _messagebox.showwarning("Busy", "Conversion is already in progress.")
                return

            src_text = self.var_src.get().strip()
            dropped_files: Optional[List[Path]] = None
            if self._dropped_files and src_text == self._dropped_label:
                dropped_files = [p for p in self._dropped_files if p.exists()]
                if not dropped_files:
                    _messagebox.showerror("Error", "None of the dropped files exist anymore.")
                    return
                if not any(not (p.is_file() and _looks_already_converted(p)) for p in dropped_files):
                    _messagebox.showerror(
                        "Error",
                        "All dropped files are already 432 Hz conversions (_432).\n"
                        "Please select original files instead.")
                    return
            else:
                self._dropped_files = None
                self._dropped_label = None
                if src_text:
                    # Strip optional quotes pasted from Windows "Copy as path".
                    cleaned = src_text.strip('"')
                    typed_src = Path(cleaned).expanduser().resolve()
                    if typed_src != self.src:
                        prev_dst = self.dst_base
                        out_cur = self.var_out.get().strip()
                        self.src = typed_src
                        if not out_cur or (prev_dst is not None and Path(out_cur).resolve() == prev_dst):
                            self._auto_set_output()
                if not self.src or not self.src.exists():
                    _messagebox.showerror("Error", "Please select a valid source folder or a single media file.")
                    return
                if self.src.is_file() and _looks_already_converted(self.src):
                    _messagebox.showerror(
                        "Error",
                        "This file is already a 432 Hz conversion (its name ends in _432).\n"
                        "Shifting it again would make the pitch audibly wrong.\n\n"
                        "Please select the original file instead.")
                    return

            # If replacing originals, output base is informational only; conversions happen via temp files next to each source.
            if self.replace_original.get():
                self.dst_base = (self.src if self.src.is_dir() else self.src.parent).resolve()
                self.var_out.set(str(self.dst_base))
            else:
                out_text = self.var_out.get().strip().strip('"')
                if not out_text:
                    _messagebox.showerror("Error", "Please select an output folder.")
                    return
                self.dst_base = Path(out_text).expanduser().resolve()
                try:
                    self.dst_base.mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    _messagebox.showerror("Error", f"Cannot create output folder:\n{self.dst_base}\n{e}")
                    return

            chosen_method = self._selected_method()
            if chosen_method == "rubberband" and not _ffmpeg_has_filter("rubberband"):
                _messagebox.showerror(
                    "Error",
                    "This FFmpeg build does not include the Rubber Band filter.\n"
                    "Please choose another method (Auto, Purist or Fast).")
                return

            self.btn.config(state="disabled")
            self.bar["value"] = 0
            self._final_message = None
            self._cancel_event.clear()
            # Snapshot settings on the main thread; Tk variables must not be read
            # from worker/pool threads, and mid-run checkbox changes can't skew a run.
            self._run_settings = {
                "src": self.src,
                "dropped_files": dropped_files,
                "dst_base": self.dst_base,
                "recursive": self.rec.get(),
                "keep": self.keep.get(),
                "same_folder": self.same_folder.get(),
                "replace_original": self.replace_original.get(),
                "method": chosen_method,
            }
            self.btn_cancel.config(state="normal")
            self.var_status.set("Scanning…")
            self.thread = threading.Thread(target=self._worker, daemon=True)
            self.thread.start()
            self._poll()

        def _poll(self):
            if self.thread and self.thread.is_alive():
                self.root.after(200, self._poll)
            else:
                self.btn.config(state="normal")
                self.btn_cancel.config(state="disabled")
                self._update_open_btn()
                if self._final_message is not None:
                    level, text = self._final_message
                    self._final_message = None
                    if level == "info":
                        _messagebox.showinfo("Done", text)
                    else:
                        _messagebox.showwarning("Done", text)
                self.bar["value"] = 0
                self.var_status.set("")

        def _worker(self):
            # Settings were snapshotted on the main thread in _start(); Tk variables
            # must never be read from worker/pool threads.
            _clear_probe_caches()
            settings = self._run_settings
            src = settings["src"]
            dropped_files: Optional[List[Path]] = settings.get("dropped_files")
            dst_base = settings["dst_base"]
            assert src and dst_base, "Source or destination not set"
            if dropped_files:
                files: List[Path] = []
                for p in dropped_files:
                    if p.is_dir():
                        files.extend(find_audio_files(
                            p, settings["recursive"],
                            progress_cb=self._scan_progress,
                            should_stop=self._cancel_event.is_set,
                        ))
                    elif p.is_file() and not _looks_already_converted(p):
                        files.append(p)
            elif src.is_file():
                files = [src]
            else:
                files = find_audio_files(
                    src, settings["recursive"],
                    progress_cb=self._scan_progress,
                    should_stop=self._cancel_event.is_set,
                )
            total = len(files)
            if self._cancel_event.is_set():
                self._final_message = ("warning", "Cancelled by user.\n\nScanned files were not converted.")
                return
            if not total:
                self._final_message = ("warning", "No media files with audio were found in the selected folder.")
                return

            # All widget updates must go through the Tk main loop (thread safety).
            self.root.after(0, lambda t=total: self.bar.config(maximum=t))

            src_is_dir = src.is_dir() and not dropped_files
            keep_existing = settings["keep"]
            same_folder = settings["same_folder"]
            replacing = settings["replace_original"]
            method = settings["method"]
            src_root = src

            # Pre-plan destination paths so parallel workers never race on colliding output filenames
            # (e.g., song.mp3 and song.ape both mapping to song_432.mp3).
            planned_pairs: List[Tuple[Path, Path]] = []
            has_any_video = False
            for f_path in files:
                has_audio, has_real_video, _, _, _ = _probe_media_info(f_path)
                if has_real_video:
                    has_any_video = True
                ext_out = _choose_output_ext(f_path.suffix, has_real_video)
                if replacing:
                    dst_file = f_path.with_name(f"{f_path.stem}.__tmp432__{f_path.suffix}")
                elif src_is_dir:
                    rel_path = f_path.relative_to(src_root)
                    if same_folder:
                        dst_file = f_path.parent / f"{f_path.stem}_432{ext_out}"
                    else:
                        dst_file = dst_base / rel_path.with_name(f"{f_path.stem}_432{ext_out}")
                else:
                    if same_folder:
                        dst_file = f_path.parent / f"{f_path.stem}_432{ext_out}"
                    else:
                        dst_file = dst_base / f"{f_path.stem}_432{ext_out}"
                planned_pairs.append((f_path, dst_file))

            if not replacing:
                planned_pairs = _disambiguate_output_paths(planned_pairs)

            workers = min(total, _parallel_workers(has_video=has_any_video))
            # Limit per-process FFmpeg threads when running multiple workers to avoid CPU oversubscription.
            per_proc_threads = 1 if workers > 1 else None

            def _convert_one(f_path: Path, dst_file: Path) -> Tuple[str, Optional[str], bool]:
                """Convert one file. Returns (status, error_detail, duration_mismatch)."""
                if self._cancel_event.is_set():
                    return "not_run", None, False

                has_audio, has_real_video, has_attached_pic, original_sample_rate, original_bitrate = \
                    _probe_media_info(f_path)
                if not has_audio:
                    # Shouldn't happen because find_audio_files filters, but be defensive.
                    logging.info(f"Skipping non-audio file after probe: {f_path}")
                    return "skipped_no_audio", None, False

                if replacing:
                    # Guard: an existing .bak means this file was already converted once;
                    # converting again would shift the pitch a second time.
                    if _has_existing_backup(f_path):
                        logging.info(f"GUI Worker: Skipping already-converted file (backup exists): {f_path}")
                        return "skipped_backed_up", None, False

                try:
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    logging.error(f"GUI Worker: Error creating directory for {dst_file.name}: {e}", exc_info=True)
                    return "failed", f"{f_path.name}: could not create output directory ({e})", False

                if keep_existing and (not replacing) and dst_file.exists() and dst_file.stat().st_size > 0:
                    logging.info(f"GUI Worker: Skipping existing file: {dst_file}")
                    return "skipped_existing", None, False

                src_sample_rate = int(original_sample_rate) if original_sample_rate else 44100
                resolved_method = _resolve_method(method, has_real_video=has_real_video)
                # The purist method intentionally slows audio by 440/432 (+1.85%);
                # real video stays 1.0x (upgraded to atempo) so A/V never desyncs.
                duration_scale = 440 / 432 if resolved_method == "pure" else 1.0
                existed_before = dst_file.exists()

                try:
                    convert_to_432(
                        f_path,
                        dst_file,
                        src_sample_rate,
                        src_sample_rate,
                        original_bitrate,
                        has_real_video=has_real_video,
                        has_attached_pic=has_attached_pic,
                        method=method,
                        ffmpeg_threads=per_proc_threads,
                        cancel_event=self._cancel_event,
                    )
                    if self._cancel_event.is_set():
                        if (not existed_before) or ('.__tmp432__' in dst_file.name):
                            dst_file.unlink(missing_ok=True)
                        return "not_run", None, False

                    # Duration sanity check (a correct pitch shift preserves duration,
                    # except for the deliberately slower "pure" method on audio-only files).
                    dur_mismatch = not self._durations_match(f_path, dst_file, duration_scale)
                    if dur_mismatch:
                        logging.warning(f"GUI Worker: Duration mismatch after conversion: {f_path.name}")
                    if replacing:
                        try:
                            _replace_original_with_backup(f_path, dst_file)
                            logging.info(f"Replaced original with 432Hz version (backup created): {f_path.name}")
                        finally:
                            # If something went wrong and temp still exists, clean it up.
                            if dst_file.exists() and '.__tmp432__' in dst_file.name:
                                try:
                                    dst_file.unlink(missing_ok=True)
                                except Exception:
                                    pass
                    return "converted", None, dur_mismatch
                except subprocess.CalledProcessError as e_conv:
                    if (replacing and '.__tmp432__' in dst_file.name) or (self._cancel_event.is_set() and not existed_before):
                        try:
                            dst_file.unlink(missing_ok=True)
                        except Exception:
                            pass
                    if self._cancel_event.is_set():
                        return "not_run", None, False
                    logging.error(f"GUI Worker: Conversion failed for {f_path.name}: {e_conv.stderr}", exc_info=False)
                    return "failed", f"{f_path.name}: {_short_error(e_conv.stderr)}", False
                except Exception as e_gen:
                    if (replacing and '.__tmp432__' in dst_file.name) or (self._cancel_event.is_set() and not existed_before):
                        try:
                            dst_file.unlink(missing_ok=True)
                        except Exception:
                            pass
                    if self._cancel_event.is_set():
                        return "not_run", None, False
                    logging.error(f"GUI Worker: Unexpected error converting {f_path.name}: {e_gen}", exc_info=True)
                    return "failed", f"{f_path.name}: unexpected error ({e_gen})", False

            def _done_ui(done: int) -> None:
                self.root.after(0, lambda d=done: self.bar.config(value=d))
                parallel_note = f" ({workers} in parallel)" if workers > 1 else ""
                self.root.after(0, lambda d=done, t=total, note=parallel_note:
                                self.var_status.set(f"Converting… {d}/{t} done{note}"))

            counters = {"converted": 0, "skipped_existing": 0, "skipped_backed_up": 0,
                        "skipped_no_audio": 0, "duration_mismatch": 0, "not_run": 0}
            failed: List[str] = []
            done = 0
            _done_ui(0)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futures = [ex.submit(_convert_one, f_path, dst_file) for f_path, dst_file in planned_pairs]
                for fut in as_completed(futures):
                    try:
                        status, detail, dur_bad = fut.result()
                    except Exception as e:
                        status, detail, dur_bad = "failed", f"(task crashed: {e})", False
                    done += 1
                    if status == "converted":
                        counters["converted"] += 1
                    elif status == "skipped_existing":
                        counters["skipped_existing"] += 1
                    elif status == "skipped_backed_up":
                        counters["skipped_backed_up"] += 1
                    elif status == "skipped_no_audio":
                        counters["skipped_no_audio"] += 1
                    elif status == "not_run":
                        counters["not_run"] += 1
                    else:  # failed
                        failed.append(detail or "unknown error")
                    if dur_bad:
                        counters["duration_mismatch"] += 1
                    _done_ui(done)

            cancelled = self._cancel_event.is_set()
            self._final_message = self._build_summary(
                counters["converted"], counters["skipped_existing"], counters["skipped_backed_up"],
                counters["skipped_no_audio"], sorted(failed),
                counters["duration_mismatch"], cancelled, counters["not_run"],
            )

        def _scan_progress(self, found: int, current: Path) -> bool:
            self.root.after(0, lambda n=found, c=current.name:
                            self.var_status.set(f"Scanning… {n} media file(s) found (checking: {c})"))
            return not self._cancel_event.is_set()

        @staticmethod
        def _durations_match(src: Path, dst: Path, expected_scale: float = 1.0) -> bool:
            a = _media_duration_seconds(src)
            b = _media_duration_seconds(dst)
            if a is None or b is None or a <= 0:
                return True  # cannot verify; do not flag
            expected = a * expected_scale
            return abs(b - expected) <= max(0.5, expected * 0.01)

        @staticmethod
        def _build_summary(converted: int, skipped_existing: int, skipped_backed_up: int,
                           skipped_no_audio: int, failed: List[str],
                           duration_mismatch: int = 0, cancelled: bool = False,
                           not_processed: int = 0) -> Tuple[str, str]:
            lines = []
            if converted:
                lines.append(f"Converted: {converted}")
            if skipped_existing:
                lines.append(f"Skipped (output already exists): {skipped_existing}")
            if skipped_backed_up:
                lines.append(f"Skipped (already converted earlier, .bak exists): {skipped_backed_up}")
            if skipped_no_audio:
                lines.append(f"Skipped (no audio stream): {skipped_no_audio}")
            if duration_mismatch:
                lines.append(f"Duration mismatch (see log): {duration_mismatch}")
            if not_processed:
                lines.append(f"Not processed (cancelled): {not_processed}")
            if failed:
                lines.append(f"Failed: {len(failed)}")
            summary = "\n".join(lines) if lines else "Nothing to do."
            prefix = "Cancelled by user.\n\n" if cancelled else ""

            if failed:
                details = "\n".join(f"- {entry}" for entry in failed[:10])
                if len(failed) > 10:
                    details += f"\n- ... and {len(failed) - 10} more (see app_converter.log)"
                head = "Conversion failed." if (converted == 0 and not cancelled) else "Conversion finished with errors."
                return ("warning", f"{prefix}{head}\n\n{summary}\n\n{details}")
            if cancelled:
                return ("warning", f"{prefix}{summary}")
            if converted:
                return ("info", f"Conversion complete!\n\n{summary}")
            return ("warning", f"No files were converted.\n\n{summary}")


# =============================================================================
# 4.  Arg‑parser & tests
# =============================================================================

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="440→432 Hz batch converter (GUI)")
    p.add_argument("folder", type=Path, nargs="?", default=None,
                   help="Optional: Source folder OR a single media file to pre-fill in GUI.")
    p.add_argument("-r", "--recursive", action="store_true", default=None,
                   help="Pre-select recursive search in GUI (default: on).")
    p.add_argument("-R", "--no-recursive", dest="recursive", action="store_false",
                   help="Pre-select non-recursive search in GUI.")
    p.add_argument("--keep", action="store_true", help="Pre-select skipping existing files in GUI.")
    p.add_argument("--replace", dest="replace_original", action="store_true",
                   help="Pre-select replacing originals (creates .bak backups) in GUI.")
    p.add_argument("--ffmpeg", dest="ffmpeg_path", type=Path,
                   help="Path to ffmpeg folder/executable for FFmpeg/FFprobe resolution.")
    p.add_argument("--out", dest="outdir", type=Path, help="Optional: Destination base folder to pre-fill in GUI.")
    p.add_argument("--method", choices=sorted(METHOD_LABELS.keys()), default="auto",
                   help="Pitch-shift method to pre-select in GUI (default: auto = fast & exact 432 Hz).")
    p.add_argument("--test", action="store_true", help="Run self‑tests and exit.")
    return p


class _Tests(unittest.TestCase):
    def test_codec_quality(self):
        self.assertIn("-b:a", _codec_for_ext(".mp3"))
        self.assertIn("512k", _codec_for_ext(".aac"))
        # ffmpeg ships no wmapro encoder; both presets must use the encodable wmav2.
        self.assertIn("wmav2", _codec_for_ext(".wma"))
        self.assertIn("wmav2", _codec_for_ext(".wma", safe=True))
        self.assertNotIn("wmapro", _codec_for_ext(".wma"))
        self.assertNotIn("wmapro", _codec_for_ext(".wma", safe=True))
        # Video MKVs must re-encode audio to AAC (matched to the source bitrate),
        # not FLAC, which only bloats already-compressed video audio.
        self.assertIn("aac", _codec_for_ext(".mkv"))
        self.assertNotIn("flac", _codec_for_ext(".mkv"))
        # WMV must use ASF-compatible wmav2, and MP3 uses fast high-quality LAME -compression_level 3.
        self.assertIn("wmav2", _codec_for_ext(".wmv"))
        self.assertIn("wmav2", _codec_for_ext(".wmv", safe=True))
        self.assertNotIn("+faststart", _codec_for_ext(".mp4"))
        self.assertIn("+faststart", _codec_for_ext(".m4a"))
        # PCM bit-depth preservation avoids bloating 16-bit WAVs to 24-bit.
        self.assertEqual(_pcm_codec_for_source(".wav", {"codec_name": "pcm_s16le", "sample_fmt": "s16", "bits_per_raw_sample": 16}),
                         ["-c:a", "pcm_s16le"])
        self.assertEqual(_pcm_codec_for_source(".wav", {"codec_name": "pcm_s24le", "sample_fmt": "s32", "bits_per_raw_sample": 24}),
                         ["-c:a", "pcm_s24le"])
        self.assertEqual(_pcm_codec_for_source(".aiff", {"codec_name": "pcm_s16be", "sample_fmt": "s16", "bits_per_raw_sample": 16}),
                         ["-c:a", "pcm_s16be"])

    def test_choose_output_ext(self):
        # Outputs keep the original audio format wherever we can encode it.
        self.assertEqual(_choose_output_ext(".wma", False), ".wma")
        self.assertEqual(_choose_output_ext(".flac", False), ".flac")
        self.assertEqual(_choose_output_ext(".mp3", False), ".mp3")
        # Formats with no FFmpeg encoder fall back to .mp3.
        self.assertEqual(_choose_output_ext(".ape", False), ".mp3")
        # Videos keep their container.
        self.assertEqual(_choose_output_ext(".mkv", True), ".mkv")

    def test_run_settings_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _save_run_settings({"last_source": "X", "last_output": "Y"}, base_dir=base)
            self.assertEqual(_load_run_settings(base_dir=base),
                             {"last_source": "X", "last_output": "Y"})
            # A corrupt settings file must not crash the app.
            (base / _SETTINGS_FILE).write_text("{broken", encoding="utf-8")
            self.assertEqual(_load_run_settings(base_dir=base), {})

    def test_estimate_audio_bitrate(self):
        from unittest import mock
        fake = json.dumps({"packets": [{"size": "12500"}] * 100,
                           "format": {"duration": "10.0"}})
        with mock.patch(f"{__name__}._popen_run",
                        return_value=PopenResult(["f"], 0, fake, "")):
            # 100 packets x 12500 bytes x 8 bits / 10 s = 1,000,000 bps
            self.assertEqual(_estimate_audio_bitrate_bps(Path("x.mkv")), 1_000_000)
        # Sampled 30s packets with duration_time must divide by sampled window duration, not full movie duration!
        sampled = json.dumps({"packets": [{"size": "1000", "duration_time": "0.02"}] * 100,
                              "format": {"duration": "7200.0"}})
        with mock.patch(f"{__name__}._popen_run",
                        return_value=PopenResult(["f"], 0, sampled, "")):
            # 100 * 1000 * 8 / (100 * 0.02) = 400,000 bps (not 800000 / 7200 = 111 bps!)
            self.assertEqual(_estimate_audio_bitrate_bps(Path("movie.mkv")), 400_000)
        broken = json.dumps({"packets": [], "format": {}})
        with mock.patch(f"{__name__}._popen_run",
                        return_value=PopenResult(["f"], 0, broken, "")):
            self.assertIsNone(_estimate_audio_bitrate_bps(Path("x.mkv")))
        # MKV BPS tags must resolve directly without packet scanning.
        self.assertEqual(_extract_bps_from_tags({"BPS-eng": "384000"}), 384000)
        self.assertEqual(_extract_bps_from_tags({"bps": "192000"}), 192000)

    def test_looks_already_converted(self):
        self.assertTrue(_looks_already_converted(Path("D:/music/song_432.mp3")))
        self.assertTrue(_looks_already_converted(Path("D:/music/song_432Hz.flac")))
        self.assertTrue(_looks_already_converted(Path("D:/music/SONG_432.M4A")))
        self.assertFalse(_looks_already_converted(Path("D:/music/song.mp3")))
        self.assertFalse(_looks_already_converted(Path("D:/music/432 ways.mp3")))
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "song.mp3"
            f.write_bytes(b"x")
            f.with_name("song.mp3.bak").write_bytes(b"x")
            self.assertTrue(_looks_already_converted(f))

    def test_parse_drop_data(self):
        self.assertIsNone(_parse_drop_data(""))
        self.assertIsNone(_parse_drop_data("{}"))
        self.assertEqual(_parse_drop_paths(""), [])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(_parse_drop_data("{" + td + "}"), root)
            f1 = root / "song one.mp3"
            f2 = root / "song two.wav"
            f1.write_bytes(b"a")
            f2.write_bytes(b"b")
            # Single unbraced path containing spaces
            self.assertEqual(_parse_drop_paths(str(f1)), [f1])
            # Multi-file braced TkDND list with spaces
            payload = f"{{{f1}}} {{{f2}}}"
            self.assertEqual(_parse_drop_paths(payload), [f1, f2])
            self.assertEqual(_parse_drop_data(payload), f1)

    def test_disambiguate_output_paths(self):
        out = Path("D:/out")
        pairs = [
            (Path("D:/in/song.mp3"), out / "song_432.mp3"),
            (Path("D:/in/song.ape"), out / "song_432.mp3"),
            (Path("D:/in/unique.flac"), out / "unique_432.flac"),
        ]
        res = _disambiguate_output_paths(pairs)
        dsts = [d for _, d in res]
        self.assertEqual(len(set(str(d).lower() for d in dsts)), 3)
        self.assertEqual(dsts[0].name, "song_mp3_432.mp3")
        self.assertEqual(dsts[1].name, "song_ape_432.mp3")
        self.assertEqual(dsts[2].name, "unique_432.flac")

    def test_short_error(self):
        self.assertEqual(_short_error(None), "unknown error")
        long_err = "x" * 500
        self.assertTrue(_short_error(long_err).endswith("..."))
        self.assertLessEqual(len(_short_error(long_err)), 200)
        self.assertEqual(_short_error("line1\nline2"), "line1 line2")

    def test_find_audio_files_filters_and_cancel(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("song.mp3", "song_432.mp3", "file.__tmp432__.mp3",
                         "~BitTorrentPartFile_a.mp3", "notes.txt", "photo.jpg", "rare.xyz"):
                (root / name).write_bytes(b"x")
            (root / "sub").mkdir()
            (root / "sub" / "deep.flac").write_bytes(b"x")

            with mock.patch(f"{__name__}._probe_has_audio", lambda p, _stop=None: True):
                found = find_audio_files(root, recursive=True)
            self.assertEqual(sorted(f.name for f in found), ["deep.flac", "rare.xyz", "song.mp3"])

            # A progress_cb returning False aborts the scan early.
            seen: List[str] = []

            def _cb(n: int, cur: Path) -> bool:
                seen.append(cur.name)
                return False

            with mock.patch(f"{__name__}._probe_has_audio", lambda p, _stop=None: True):
                aborted = find_audio_files(root, recursive=True, progress_cb=_cb)
            self.assertEqual(len(seen), 1)
            self.assertLessEqual(len(aborted), 1)

            # should_stop short-circuits every probe.
            with mock.patch(f"{__name__}._probe_has_audio",
                            lambda p, _stop=None: not (_stop is not None and _stop())):
                stopped = find_audio_files(root, recursive=True, should_stop=lambda: True)
            self.assertEqual(stopped, [])

    def test_audio_filter_chain(self):
        ratio = 432 / 440
        pure = _audio_filter_chain(44100, 44100, "pure")
        self.assertIn("asetrate=44100*", pure)
        self.assertNotIn("atempo", pure)
        self.assertIn("aresample=44100", pure)

        rb = _audio_filter_chain(44100, 44100, "rubberband")
        self.assertIn(f"rubberband=pitch={ratio:.8f}", rb)
        self.assertIn("channels=together", rb)
        self.assertNotIn("asetrate", rb)

        at = _audio_filter_chain(44100, 44100, "atempo")
        self.assertIn(f"atempo={1/ratio:.8f}", at)
        self.assertIn("aresample=44100", at)

        # Mixed-SR multi-track files must get per-stream filter chains.
        multi = _build_audio_filter_args(
            [{"sample_rate": 48000}, {"sample_rate": 44100}], 48000, 48000, "atempo", ".mkv",
        )
        self.assertIn("-filter:a:0", multi)
        self.assertIn("-filter:a:1", multi)
        self.assertIn("asetrate=48000*", multi[multi.index("-filter:a:0") + 1])
        self.assertIn("asetrate=44100*", multi[multi.index("-filter:a:1") + 1])
        # Opus target SR must normalize 44100 -> 48000.
        opus_args = _build_audio_filter_args([{"sample_rate": 44100}], 44100, 44100, "atempo", ".opus")
        self.assertIn("aresample=48000", opus_args[1])

    def test_ffmpeg_has_filter_and_resolve(self):
        from unittest import mock
        fake_filters = (
            "Filters:\n"
            " T.. aformat           Convert the input audio to one of the given formats.\n"
            " T.C rubberband        Apply high-quality pitch shifting.\n"
        )
        with mock.patch(f"{__name__}._popen_run",
                        return_value=PopenResult(["f"], 0, fake_filters, "")), \
                mock.patch(f"{__name__}._FFMPEG_FILTERS_CACHE", None):
            self.assertTrue(_ffmpeg_has_filter("rubberband"))
            self.assertTrue(_ffmpeg_has_filter("aformat"))
            self.assertFalse(_ffmpeg_has_filter("nonexistent"))

        # Auto resolves to fast & exact atempo for both music and video.
        self.assertEqual(_resolve_method("auto"), "atempo")
        self.assertEqual(_resolve_method("auto", has_real_video=True), "atempo")
        # Pure on real video would desync audio (+1.85%) from copied video -> must upgrade to atempo.
        self.assertEqual(_resolve_method("pure", has_real_video=True), "atempo")
        # Explicit audio choices are preserved.
        self.assertEqual(_resolve_method("pure"), "pure")
        self.assertEqual(_resolve_method("rubberband"), "rubberband")

    def test_parallel_workers(self):
        from unittest import mock
        # Single-core / unknown CPU -> sequential (1 worker).
        with mock.patch(f"{__name__}.os.cpu_count", lambda: 1):
            self.assertEqual(_parallel_workers(), 1)
        with mock.patch(f"{__name__}.os.cpu_count", lambda: None):
            self.assertEqual(_parallel_workers(), 1)
        # Small dual-core -> 1; quad-core -> 3; 12-thread -> 11 for audio, 4 for video.
        with mock.patch(f"{__name__}.os.cpu_count", lambda: 2):
            self.assertEqual(_parallel_workers(), 1)
        with mock.patch(f"{__name__}.os.cpu_count", lambda: 4):
            self.assertEqual(_parallel_workers(), 3)
        with mock.patch(f"{__name__}.os.cpu_count", lambda: 12):
            self.assertEqual(_parallel_workers(), 11)
            self.assertEqual(_parallel_workers(has_video=True), 4)
        # Big CPUs are capped at 12 audio / 4 video parallel conversions.
        with mock.patch(f"{__name__}.os.cpu_count", lambda: 32):
            self.assertEqual(_parallel_workers(), 12)
            self.assertEqual(_parallel_workers(has_video=True), 4)

    def test_cover_art_preservation_all_formats(self):
        """End-to-end regression: WAV and every supported audio format must preserve cover art."""
        if _FFMPEG == "ffmpeg":
            try:
                _resolve_ffmpeg(None)
            except SystemExit:
                self.skipTest("FFmpeg unavailable")
        check = _popen_run([_FFMPEG, "-version"], capture_output=True, text=True, errors="ignore")
        if check.returncode != 0:
            self.skipTest("FFmpeg unavailable")

        def _ff(args: List[str]) -> None:
            r = _popen_run([_FFMPEG, "-y", *args], capture_output=True, text=False)
            if r.returncode != 0:
                self.fail(f"Setup ffmpeg failed: {_clean_ffmpeg_err(r.stderr or b'')}")

        def _probe_json(p: Path) -> dict:
            r = _popen_run(
                [_FFPROBE, "-v", "quiet", "-print_format", "json", "-show_streams", "-show_format", str(p)],
                capture_output=True, text=True, errors="ignore",
            )
            return json.loads(r.stdout or "{}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_wav = root / "base.wav"
            jpg = root / "cover.jpg"
            png = root / "cover.png"
            webp = root / "cover.webp"
            big_jpg = root / "big.jpg"
            _ff(["-f", "lavfi", "-i", "sine=frequency=440:duration=1", "-ar", "44100", "-ac", "2", str(base_wav)])
            _ff(["-f", "lavfi", "-i", "color=c=red:s=64x64:d=1", "-frames:v", "1", str(jpg)])
            _ff(["-f", "lavfi", "-i", "color=c=blue:s=64x64:d=1", "-frames:v", "1", str(png)])
            _ff(["-f", "lavfi", "-i", "color=c=green:s=64x64:d=1", "-frames:v", "1", str(webp)])
            _ff(["-f", "lavfi", "-i", "testsrc2=s=640x480:d=1", "-vf", "noise=alls=80:allf=t", "-frames:v", "1", "-q:v", "2", str(big_jpg)])

            jb = jpg.read_bytes()
            pb = png.read_bytes()
            big_b = big_jpg.read_bytes()
            self.assertEqual(_parse_image_dimensions(jb, "image/jpeg"), (64, 64))
            self.assertEqual(_parse_image_dimensions(pb, "image/png"), (64, 64))
            self.assertGreater(len(big_b), 65535)  # Exercises ASF Metadata Library (>64KB) path

            cov_small = {"data": jb, "mime": "image/jpeg", "ext": ".jpg", "width": 64, "height": 64, "pic_type": 3, "description": ""}
            cov_big = {"data": big_b, "mime": "image/jpeg", "ext": ".jpg", "width": 640, "height": 480, "pic_type": 3, "description": ""}
            id3_tag = _build_id3v23_tag([cov_small], {"title": "Песен 432", "artist": "Тест Артист", "album": "Албум"})

            sources: List[Tuple[str, Path, str]] = []

            # 1. WAV with RIFF 'id3 ' chunk
            src_wav = root / "in.wav"
            shutil.copy2(base_wav, src_wav)
            _inject_wav_id3_chunk(src_wav, id3_tag)
            sources.append(("wav->wav", src_wav, ".wav"))

            # 2. MP3 -> MP3 (must keep cover & write ID3v2.3)
            src_mp3 = root / "in.mp3"
            _ff(["-i", str(base_wav), "-i", str(jpg), "-map", "0:a", "-map", "1:v",
                 "-c:a", "libmp3lame", "-c:v", "copy", "-id3v2_version", "3", "-disposition:v", "attached_pic",
                 "-metadata", "title=Песен MP3", "-metadata", "artist=Артист", str(src_mp3)])
            sources.append(("mp3->mp3", src_mp3, ".mp3"))

            # 3. MP3 -> WAV (cross-format synthesized ID3v2.3 into RIFF id3 chunk)
            sources.append(("mp3->wav", src_mp3, ".wav"))

            # 4. M4A & M4B
            for ext in (".m4a", ".m4b"):
                p = root / f"in{ext}"
                _ff(["-i", str(base_wav), "-i", str(jpg), "-map", "0:a", "-map", "1:v",
                     "-c:a", "aac", "-c:v", "copy", "-disposition:v", "attached_pic", str(p)])
                sources.append((f"{ext}->{ext}", p, ext))

            # 5. FLAC (PNG cover)
            src_flac = root / "in.flac"
            _ff(["-i", str(base_wav), "-i", str(png), "-map", "0:a", "-map", "1:v",
                 "-c:a", "flac", "-c:v", "copy", "-disposition:v", "attached_pic", str(src_flac)])
            sources.append(("flac->flac", src_flac, ".flac"))

            # 6. OGG, OGA, OPUS
            mf = root / "ogg.ffmeta"
            mf.write_text(f";FFMETADATA1\nTITLE=OggПесен\nARTIST=OggАртист\nMETADATA_BLOCK_PICTURE={_build_flac_picture_b64(cov_small)}\n", encoding="utf-8")
            for ext, codec in ((".ogg", ["-c:a", "libvorbis"]), (".oga", ["-c:a", "libvorbis"]), (".opus", ["-c:a", "libopus"])):
                p = root / f"in{ext}"
                _ff(["-i", str(base_wav), "-f", "ffmetadata", "-i", str(mf),
                     "-map", "0:a", "-map_metadata:s:a:0", "1", *codec, str(p)])
                sources.append((f"{ext}->{ext}", p, ext))

            # 7. WMA small (<64KB) and WMA large (>64KB via Metadata Library Object)
            for label, cov in (("wma_small", cov_small), ("wma_big", cov_big)):
                p = root / f"{label}.wma"
                _ff(["-i", str(base_wav), "-c:a", "wmav2", "-metadata", "title=WMA Test", str(p)])
                _inject_wma_covers(p, [cov])
                sources.append((f"{label}->wma", p, ".wma"))

            # 8. AAC (raw ADTS + ID3v2.3)
            src_aac = root / "in.aac"
            _ff(["-i", str(base_wav), "-c:a", "aac", str(src_aac)])
            _inject_aac_id3(src_aac, id3_tag)
            sources.append(("aac->aac", src_aac, ".aac"))

            # 9. AIFF
            src_aiff = root / "in.aiff"
            _ff(["-i", str(base_wav), "-i", str(jpg), "-map", "0:a", "-map", "1:v",
                 "-c:a", "pcm_s16be", "-c:v", "copy", "-write_id3v2", "1", "-id3v2_version", "3",
                 "-disposition:v", "attached_pic", str(src_aiff)])
            sources.append(("aiff->aiff", src_aiff, ".aiff"))

            # 10. MKA (Matroska audio attachment)
            src_mka = root / "in.mka"
            _ff(["-i", str(base_wav), "-map", "0:a", "-c:a", "aac",
                 "-attach", str(jpg), "-metadata:s:t", "mimetype=image/jpeg", "-metadata:s:t", "filename=cover.jpg", str(src_mka)])
            sources.append(("mka->mka", src_mka, ".mka"))

            # 11. WV (WavPack + APEv2)
            src_wv = root / "in.wv"
            _ff(["-i", str(base_wav), "-c:a", "wavpack", "-metadata", "title=WV Песен", str(src_wv)])
            _inject_wv_ape_covers(src_wv, [cov_small])
            sources.append(("wv->wv", src_wv, ".wv"))

            # 12. MP3 with WebP cover -> M4A (must transcode cover to JPEG instead of crashing!)
            src_webp = root / "in_webp.mp3"
            _ff(["-i", str(base_wav), "-i", str(webp), "-map", "0:a", "-map", "1:v",
                 "-c:a", "libmp3lame", "-c:v", "copy", "-id3v2_version", "3", "-disposition:v", "attached_pic", str(src_webp)])
            sources.append(("webp->m4a", src_webp, ".m4a"))

            for idx, (label, src, out_ext) in enumerate(sources):
                with self.subTest(case=label):
                    _MEDIA_INFO_CACHE.clear()
                    has_a, has_v, has_pic, sr, br = _probe_media_info(src)
                    self.assertTrue(has_a, f"{label}: source should have audio")
                    self.assertFalse(has_v, f"{label}: source should not be classified as real video")
                    self.assertTrue(has_pic, f"{label}: source should detect cover art")

                    dst = root / f"out_{idx}_{label.replace('->', '_')}{out_ext}"
                    convert_to_432(
                        src, dst, sr or 44100, sr or 44100, br,
                        has_real_video=has_v, has_attached_pic=has_pic, method="atempo",
                    )
                    self.assertTrue(dst.is_file() and dst.stat().st_size > 0)

                    info = _probe_json(dst)
                    streams = info.get("streams") or []
                    has_out_audio = any(s.get("codec_type") == "audio" for s in streams)
                    has_out_cover = any(
                        s.get("codec_type") == "video" and int((s.get("disposition") or {}).get("attached_pic", 0)) == 1
                        for s in streams
                    )
                    self.assertTrue(has_out_audio, f"{label}: output missing audio stream")
                    self.assertTrue(has_out_cover, f"{label}: output lost cover art! streams={streams}")

                    # Verify output decodes cleanly with ffmpeg (no corrupt container headers).
                    dec = _popen_run([_FFMPEG, "-v", "error", "-i", str(dst), "-f", "null", "-"],
                                     capture_output=True, text=True, errors="ignore")
                    self.assertEqual(dec.returncode, 0, f"{label}: decode error: {dec.stderr}")

                    if out_ext == ".mp3":
                        self.assertTrue(dst.read_bytes().startswith(b"ID3\x03\x00"), "MP3 should write ID3v2.3")
                    if label == ".ogg->.ogg" or label == ".opus->.opus":
                        a_tags = next((s.get("tags") or {} for s in streams if s.get("codec_type") == "audio"), {})
                        self.assertEqual(a_tags.get("TITLE"), "OggПесен")
                    if label == "wv->wv":
                        f_tags = (info.get("format") or {}).get("tags") or {}
                        self.assertEqual(f_tags.get("title") or f_tags.get("Title"), "WV Песен")
                    if label == "wav->wav":
                        # 16-bit WAV input must stay 16-bit pcm_s16le (no +50% bloat to 24-bit).
                        a_stream = next(s for s in streams if s.get("codec_type") == "audio")
                        self.assertEqual(a_stream.get("codec_name"), "pcm_s16le")

    def test_432hz_pitch_accuracy_multi_stream_and_single_probe(self):
        """End-to-end: verify genuine 440->432 Hz frequency shift, multi-SR video, single probe & cancel."""
        import math
        import wave
        from unittest import mock

        if _FFMPEG == "ffmpeg":
            try:
                _resolve_ffmpeg(None)
            except SystemExit:
                self.skipTest("FFmpeg unavailable")
        if _popen_run([_FFMPEG, "-version"], capture_output=True, text=True, errors="ignore").returncode != 0:
            self.skipTest("FFmpeg unavailable")

        def _peak_hz_stdlib(media_path: Path, stream_sel: str = "0:a:0") -> Tuple[float, float]:
            """Decode audio stream to 16-bit mono WAV and find spectral peak around 420..450 Hz (pure stdlib Goertzel)."""
            tmp_w = media_path.with_name(media_path.stem + f"_{stream_sel.replace(':', '_')}_chk.wav")
            r = _popen_run(
                [_FFMPEG, "-y", "-v", "error", "-i", str(media_path), "-map", stream_sel,
                 "-ac", "1", "-c:a", "pcm_s16le", str(tmp_w)],
                capture_output=True, text=False,
            )
            self.assertEqual(r.returncode, 0, f"decode failed: {_clean_ffmpeg_err(r.stderr or b'')}")
            with wave.open(str(tmp_w), "rb") as wf:
                fs = wf.getframerate()
                n = wf.getnframes()
                raw = wf.readframes(n)
            tmp_w.unlink(missing_ok=True)
            samples = struct.unpack(f"<{n}h", raw)
            # Analyze 1.5s steady middle window
            start = min(fs, max(0, n // 4))
            seg = samples[start:min(n, start + int(fs * 1.5))]

            def _goertzel(freq: float) -> float:
                coeff = 2.0 * math.cos(2.0 * math.pi * freq / fs)
                s1 = s2 = 0.0
                for x in seg:
                    s0 = x + coeff * s1 - s2
                    s2 = s1
                    s1 = s0
                return s1 * s1 + s2 * s2 - coeff * s1 * s2

            best_f, best_p = 432.0, -1.0
            for f2 in range(850, 892):  # 425.0 .. 445.5 Hz in 0.5 Hz steps
                f = f2 / 2.0
                p = _goertzel(f)
                if p > best_p:
                    best_p, best_f = p, f
            center = best_f
            for f20 in range(int((center - 0.6) * 20), int((center + 0.6) * 20) + 1):
                f = f20 / 20.0
                p = _goertzel(f)
                if p > best_p:
                    best_p, best_f = p, f
            return best_f, n / float(fs)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sine = root / "a440.wav"
            r0 = _popen_run(
                [_FFMPEG, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=4",
                 "-ar", "44100", "-ac", "2", "-c:a", "pcm_s16le", str(sine)],
                capture_output=True, text=False,
            )
            self.assertEqual(r0.returncode, 0)

            # 1. Verify genuine 432 Hz pitch across auto, atempo, pure (and rubberband if available)
            methods = ["auto", "atempo", "pure"]
            if _ffmpeg_has_filter("rubberband"):
                methods.append("rubberband")
            for meth in methods:
                with self.subTest(method=meth):
                    dst = root / f"out_{meth}.wav"
                    convert_to_432(sine, dst, 44100, 44100, None, method=meth)
                    hz, dur = _peak_hz_stdlib(dst)
                    tol = 0.5 if meth == "rubberband" else 0.15
                    self.assertAlmostEqual(hz, 432.0, delta=tol, msg=f"{meth} peaked at {hz:.2f} Hz instead of 432 Hz")
                    expected_dur = 4.0 * (440 / 432) if meth == "pure" else 4.0
                    self.assertAlmostEqual(dur, expected_dur, delta=0.15, msg=f"{meth} duration mismatch: {dur:.3f}s")

            # 2. Multi-audio-stream video (Track 0 = 48 kHz, Track 1 = 44.1 kHz) + video pure desync guard
            mkv_multi = root / "multi_sr.mkv"
            r_mkv = _popen_run(
                [_FFMPEG, "-y", "-v", "error",
                 "-f", "lavfi", "-i", "color=c=black:s=64x64:r=24:d=4",
                 "-f", "lavfi", "-i", "sine=frequency=440:duration=4:sample_rate=48000",
                 "-f", "lavfi", "-i", "sine=frequency=440:duration=4:sample_rate=44100",
                 "-map", "0:v", "-map", "1:a", "-map", "2:a",
                 "-c:v", "mpeg4", "-c:a", "aac", "-b:a", "128k", str(mkv_multi)],
                capture_output=True, text=False,
            )
            self.assertEqual(r_mkv.returncode, 0, _clean_ffmpeg_err(r_mkv.stderr or b""))
            _clear_probe_caches()
            has_a, has_v, has_pic, sr, br = _probe_media_info(mkv_multi)
            self.assertTrue(has_a and has_v and not has_pic)
            self.assertEqual(sr, 48000)

            mkv_out = root / "multi_sr_432.mkv"
            # Even with method="pure", real video must preserve 4.0s duration and shift BOTH tracks to 432 Hz!
            convert_to_432(mkv_multi, mkv_out, sr or 48000, sr or 48000, br,
                           has_real_video=True, has_attached_pic=False, method="pure")
            hz0, dur0 = _peak_hz_stdlib(mkv_out, "0:a:0")
            hz1, dur1 = _peak_hz_stdlib(mkv_out, "0:a:1")
            self.assertAlmostEqual(hz0, 432.0, delta=0.25, msg=f"Track 0 (48kHz) got {hz0:.2f} Hz")
            self.assertAlmostEqual(hz1, 432.0, delta=0.25, msg=f"Track 1 (44.1kHz) got {hz1:.2f} Hz")
            self.assertAlmostEqual(dur0, 4.0, delta=0.25)
            self.assertAlmostEqual(dur1, 4.0, delta=0.25)

            # 3. Single-probe cache check: _probe_media_info + _probe_cover_and_tags + _media_duration_seconds = 1 ffprobe!
            _clear_probe_caches()
            orig_popen = _popen_run
            probe_calls = []

            def _counting_popen(cmd, *a, **kw):
                if cmd and str(cmd[0]) == str(_FFPROBE):
                    probe_calls.append(cmd)
                return orig_popen(cmd, *a, **kw)

            with mock.patch(f"{__name__}._popen_run", side_effect=_counting_popen):
                _probe_media_info(sine)
                _probe_cover_and_tags(sine)
                dur_cached = _media_duration_seconds(sine)
            self.assertEqual(len(probe_calls), 1, f"Expected 1 cached ffprobe call for WAV, got {len(probe_calls)}")
            self.assertAlmostEqual(dur_cached or 0.0, 4.0, delta=0.1)

            # 4. Immediate cancellation terminates active FFmpeg cleanly.
            cancel_ev = threading.Event()
            cancel_ev.set()
            r_cancel = _popen_run([_FFMPEG, "-version"], capture_output=True, text=True, cancel_event=cancel_ev)
            self.assertNotEqual(r_cancel.returncode, 0)
            self.assertIn("Cancelled", str(r_cancel.stderr))

    @unittest.skipIf(_tk is None, "tkinter not available")
    def test_build_summary(self):
        s = _ConverterGUI._build_summary
        level, text = s(5, 1, 2, 0, [], duration_mismatch=1)
        self.assertEqual(level, "info")
        self.assertIn("Converted: 5", text)
        self.assertIn("Skipped (output already exists): 1", text)
        self.assertIn("Skipped (already converted earlier, .bak exists): 2", text)
        self.assertIn("Duration mismatch (see log): 1", text)

        level, text = s(5, 0, 0, 0, [], cancelled=True)
        self.assertEqual(level, "warning")
        self.assertIn("Cancelled by user.", text)

        level, text = s(5, 0, 0, 0, [], cancelled=True, not_processed=7)
        self.assertIn("Not processed (cancelled): 7", text)

        level, text = s(0, 0, 0, 0, ["a.mp3: boom"])
        self.assertEqual(level, "warning")
        self.assertIn("Conversion failed.", text)
        self.assertIn("a.mp3: boom", text)


def _run_tests():
    logging.info("Running self-tests...")
    try:
        _resolve_ffmpeg(None)
    except SystemExit:
        logging.warning("FFmpeg/FFprobe not found during test setup. Some tests might be limited.")

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTest(loader.loadTestsFromTestCase(_Tests))
    import io
    stream = sys.stderr if sys.stderr is not None else io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=2)
    rc = runner.run(suite)
    if sys.stderr is None:
        logging.info("Self-test output:\n" + stream.getvalue())
    sys.exit(0 if rc.wasSuccessful() else 1)


# =============================================================================
# 5.  Entrypoint
# =============================================================================

def main():
    _setup_logging()
    args = _build_parser().parse_args()
    logging.info(f"Application started with arguments: {args}")

    if args.test:
        _run_tests()
        return

    try:
        _resolve_ffmpeg(args.ffmpeg_path)
    except SystemExit:
        if _tk and _messagebox:
            _messagebox.showerror("FFmpeg Error", "FFmpeg/FFprobe not found. Please see app_converter.log for details.")
        else:
            print("CRITICAL: FFmpeg/FFprobe not found. Check log.", file=sys.stderr)
        sys.exit(1)

    if _tk is None:
        logging.critical("Tkinter components not available. GUI cannot run.")
        print("CRITICAL ERROR: Tkinter is not installed or not working correctly.", file=sys.stderr)
        sys.exit(1)

    root_tk_instance = None
    try:
        if _TkDnD is not None:
            root_tk_instance = _TkDnD.Tk()
        else:
            root_tk_instance = _tk.Tk()
            logging.warning("TkinterDnD not available, drag and drop will not work.")
    except _tk.TclError as e:
        logging.critical(f"Failed to initialize Tkinter root window: {e}", exc_info=True)
        print(f"CRITICAL ERROR: Failed to initialize Tkinter root window: {e}", file=sys.stderr)
        sys.exit(1)

    if root_tk_instance:
        logging.info("Starting GUI.")
        _ConverterGUI(root_tk_instance, args)
        root_tk_instance.mainloop()
        logging.info("GUI mainloop finished.")


if __name__ == "__main__":
    main()
