"""Repeatable, offline Linux CLI benchmark. Run with the project's Python."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
LOGHUB_SHA256 = "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f"
CSV = ["-o", "report.csv"]
JSON = ["-o", "report.json"]
MODES = {
    "basic": [],
    "window": ["-w", "300"],
    "filter": ["--ip", "192.0.2.1"],
    "sample": ["-e"],
    "all": ["--evidence-all"],
    "csv": CSV,
    "json": JSON,
    "both": CSV + JSON,
    "full": ["-w", "300", "--evidence-all"] + CSV + JSON,
    "many_ips": [],
}


def generate(path, count, addresses):
    digest = hashlib.sha256()
    with path.open("wb") as stream:
        for i in range(count // 10):
            addr = i % addresses
            ip = f"192.0.2.{addr + 1}" if addr < 8 else f"2001:db8::{addr:x}"
            stamp = f"2026-07-20T08:{i // 6000:02}:{i // 100 % 60:02}"
            prefix = f"{stamp} lab sshd-session[{100 + i % 30000}]: "
            user = f"user{i % 7} from {ip} port {40000 + i % 10000}"
            chunk = (
                f"{prefix}Invalid user {user}\n"
                f"{prefix}Failed password for invalid user {user} ssh2\n"
                + f"{stamp} lab systemd[1]: Finished scheduled job.\n" * 8
            ).encode()
            stream.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


def measure(log, mode):
    outputs = [log.parent / f"report.{ext}" for ext in ("csv", "json")]
    for path in outputs:
        path.unlink(missing_ok=True)
    args = [sys.executable, "-B", "-m", "logsentry.main", "-l", str(log)]
    args.extend(str(log.parent / v) if v.startswith("report.") else v for v in MODES[mode])
    start = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            os.chdir(ROOT)
            os.environ.pop("VT_API_KEY", None)
            resource.setrlimit(resource.RLIMIT_AS, (1536 << 20,) * 2)
            resource.setrlimit(resource.RLIMIT_CPU, (120, 125))
            resource.setrlimit(resource.RLIMIT_FSIZE, (512 << 20,) * 2)
            with open(os.devnull, "w") as sink:
                os.dup2(sink.fileno(), 1)
            os.execv(sys.executable, args)
        finally:
            os._exit(127)
    _, status, usage = os.wait4(pid, 0)
    wall = time.perf_counter() - start
    if status:
        raise RuntimeError(f"{mode}: CLI exit {os.waitstatus_to_exitcode(status)}")
    size = sum(p.stat().st_size for p in outputs if p.name in MODES[mode])
    return dict(wall_s=wall, user_s=usage.ru_utime, system_s=usage.ru_stime,
                cpu_pct=100 * (usage.ru_utime + usage.ru_stime) / wall,
                rss_mib=usage.ru_maxrss / 1024, output_bytes=size)


def save(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--sizes", nargs="+", type=int,
                        default=[1000, 10000, 50000, 100000, 500000, 1000000])
    parser.add_argument("--runs", type=int, default=5)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--full-matrix", action="store_true")
    profile.add_argument("--basic-only", action="store_true", help="Repeat the README scaling series")
    profile.add_argument("--loghub", type=Path, help="Use the public OpenSSH_2k.log sample instead")
    args = parser.parse_args()
    if args.runs < 1 or any(n % 10 or not 1000 <= n <= 1000000 for n in args.sizes):
        parser.error("Use positive runs and multiples of 10 from 1000 to 1000000")
    if args.loghub:
        if hashlib.sha256(args.loghub.read_bytes()).hexdigest() != LOGHUB_SHA256:
            parser.error("Expected the documented Loghub OpenSSH_2k.log sample")
        args.sizes = [2000]
    dest = args.destination.resolve()
    dest.mkdir(mode=0o700)
    metadata = dict(python=sys.version, platform=platform.platform(), command=sys.argv,
                    cpu=next(s for s in Path("/proc/cpuinfo").read_text().splitlines()
                             if s.startswith("model name")),
                    ram=Path("/proc/meminfo").read_text().splitlines()[0],
                    commit=subprocess.check_output(["git", "rev-parse", "HEAD"],
                                                   cwd=ROOT, text=True).strip())
    (dest / "environment.json").write_text(json.dumps(metadata, indent=2))
    runs, summaries = [], []
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        log = Path(tmp) / "auth.log"
        for count in args.sizes:
            if args.loghub:
                shutil.copyfile(args.loghub, log)
                digest = LOGHUB_SHA256
            else:
                digest = generate(log, count, 8)
            for mode in MODES:
                if args.basic_only and mode != "basic":
                    continue
                if args.loghub and mode in ("many_ips", "filter"):
                    continue
                if count > 100000 and not args.full_matrix and mode not in ("basic", "filter", "sample"):
                    continue
                if mode == "many_ips":
                    digest = generate(log, count, min(count // 50, 2000))
                info = dict(lines=count, mode=mode, sha256=digest, input_bytes=log.stat().st_size)
                measure(log, mode)
                values = []
                for index in range(args.runs):
                    row = measure(log, mode)
                    row["lines_s"] = count / row["wall_s"]
                    row["mb_s"] = info["input_bytes"] / 1e6 / row["wall_s"]
                    values.append(row)
                    runs.append(dict(info, run=index + 1, **row))
                summary = info.copy()
                for key in values[0]:
                    samples = [v[key] for v in values]
                    for fn in (min, statistics.median, max):
                        summary[f"{key}_{fn.__name__}"] = fn(samples)
                summaries.append(summary)
                save(dest / "runs.csv", runs)
                save(dest / "summary.csv", summaries)
                print(count, mode, round(summary["wall_s_median"], 3),
                      round(summary["rss_mib_median"], 1), flush=True)
    from chart import render
    render(dest)


if __name__ == "__main__":
    main()
