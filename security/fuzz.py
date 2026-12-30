"""Deterministic corpus, bounded mutations and reproducible long campaigns."""

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path

from security.corpus import ADAPTERS, Case, cases, seed_cases
from security.runner import run_case


def fingerprints():
    """Record the actual imported implementation, including installed-wheel runs."""
    import liuxin_alpha_plugins_compression as api

    roots = {
        "implementation": Path(api.__file__).parent,
        "harness": Path(__file__).parent,
    }
    return {
        group: {
            str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.glob("*.py"))
        }
        for group, root in roots.items()
    }


def case_record(case, directory, number):
    """Save all inputs and fixture-only credentials needed for exact replay."""
    (directory / f"{number}.bin").write_bytes(case.data)

    def record(data):
        return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    result = {
        **record(case.data),
        "name": case.name,
        "adapter": case.adapter,
        "expected": case.expected,
        "limit": case.limit,
        "password": case.password,
        "parts": [],
    }
    for index, (name, data) in enumerate(case.parts):
        file = f"{number}-part-{index}.bin"
        (directory / file).write_bytes(data)
        result["parts"].append({"name": name, "file": file, **record(data)})
    return result


def load_case(record, directory, number, adapter):
    def read(file, metadata):
        if Path(file).name != file:
            raise ValueError("Invalid fixture filename")
        path = directory / file
        if path.stat().st_size > 2 * 1024**2:
            raise ValueError("Seed exceeds 2 MiB input budget")
        data = path.read_bytes()
        if (
            len(data) != metadata["bytes"]
            or hashlib.sha256(data).hexdigest() != metadata["sha256"]
        ):
            raise ValueError("Seed corpus checksum mismatch")
        return data

    parts = record.get("parts", [])
    if len(parts) > 128:
        raise ValueError("Too many seed volumes")
    return Case(
        record.get("name", "seed"),
        adapter,
        read(f"{number}.bin", record),
        record.get("expected", "bounded"),
        record.get("limit", 64 * 1024),
        tuple((p["name"], read(p["file"], p)) for p in parts),
        record.get("password"),
    )


def seed_corpus(adapters, destination, source=None):
    """Version 2 stores complete volume sets; version 1 remains readable."""
    initial = {}
    if source is None:
        initial = {adapter: seed_cases(adapter) for adapter in adapters}
    else:
        manifest = json.loads((source / "manifest.json").read_text())
        if manifest.get("version") not in (1, 2):
            raise ValueError("Unsupported seed corpus manifest version")
        for adapter in adapters:
            records = manifest["adapters"][adapter]
            if not records or len(records) > 256:
                raise ValueError("Seed corpus must contain 1 to 256 seeds per adapter")
            initial[adapter] = [
                load_case(record, source / adapter, number, adapter)
                for number, record in enumerate(records)
            ]
    manifest = {"version": 2, "adapters": {}}
    for adapter, values in initial.items():
        directory = destination / adapter
        directory.mkdir(parents=True, exist_ok=False)
        manifest["adapters"][adapter] = [
            case_record(case, directory, number) for number, case in enumerate(values)
        ]
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return initial


def mutate_case(case, rng, name):
    parts = list(case.parts)
    index = rng.randrange(len(parts)) if parts else 0
    data = parts[index][1] if parts else case.data
    for _ in range(rng.randrange(1, 5)):
        data = mutate(data, rng)
    if parts:
        parts[index] = (parts[index][0], data)
        data = parts[0][1]
    return replace(case, name=name, data=data, parts=tuple(parts), expected="bounded")


def decoder_records():
    result = {}
    for name in ("unrar", "7zz", "7z"):
        path = os.environ.get("LIUXIN_UNRAR") if name == "unrar" else None
        path = path or shutil.which(name)
        if path and Path(path).is_file():
            result[name] = {
                "path": str(Path(path).resolve()),
                "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            }
    return result


def mutate(data, rng):
    value = bytearray(data)
    operation = rng.randrange(7)
    at = rng.randrange(len(value) + 1)
    if operation == 0 and value:
        value[rng.randrange(len(value))] ^= 1 << rng.randrange(8)
    elif operation == 1:
        del value[at : at + rng.randrange(1, 257)]
    elif operation == 2:
        value[at:at] = rng.randbytes(rng.randrange(1, 65))
    elif operation == 3:
        value = value[:at]
    elif operation == 4:
        value[at : at + 8] = rng.choice(
            [b"\xff" * 8, b"\x00" * 8, b"../x\x00../", b"\xc0\xaf\xed\xa0\x80"]
        )
    elif operation == 5:
        value[at:at] = value[max(0, at - 512) : at]
    else:
        value += rng.choice([data[:512], b"\x00" * 1024, b"PK\x05\x06" + b"\xff" * 18])
    return bytes(value[: 2 * 1024**2])


def minimize(case, result, *, max_attempts=24):
    """Bounded delta reduction preserving the failure class, not merely rejection."""
    data = case.data
    signature = (result["outcome"], result.get("exception"), result.get("phase"))
    attempts = 0
    chunk = max(1, len(data) // 2)
    while chunk and attempts < max_attempts:
        reduced = False
        for offset in range(0, len(data), chunk):
            candidate = data[:offset] + data[offset + chunk :]
            trial = run_case(
                replace(
                    case,
                    data=candidate,
                    parts=((case.parts[0][0], candidate), *case.parts[1:])
                    if case.parts
                    else (),
                ),
                auto=result["auto"],
            )
            attempts += 1
            if (
                trial["outcome"],
                trial.get("exception"),
                trial.get("phase"),
            ) == signature and not trial["passed"]:
                data, reduced = candidate, True
                break
            if attempts >= max_attempts:
                break
        if not reduced:
            chunk //= 2
    return data, attempts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", choices=ADAPTERS)
    parser.add_argument("--corpus", action="store_true")
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--seconds", type=float)
    parser.add_argument("--seed", type=int, default=20261216)
    parser.add_argument(
        "--seed-corpus",
        type=Path,
        help="Replay the exact saved seed bytes from a previous mutation run",
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--minimize", action="store_true")
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--auto", action="store_true")
    args = parser.parse_args(argv)
    if args.iterations <= 0 or (args.seconds is not None and args.seconds <= 0):
        parser.error("iterations and seconds must be positive")
    if args.replay and not args.adapter:
        parser.error("--replay requires --adapter")
    if args.seed_corpus and (args.corpus or args.replay):
        parser.error("--seed-corpus applies only to mutation campaigns")
    args.output.mkdir(parents=True, exist_ok=True)
    if any(
        (args.output / name).exists()
        for name in ("results.jsonl", "summary.json", "seeds")
    ):
        parser.error("Output already contains a campaign; use a new directory")
    adapters = (args.adapter,) if args.adapter else ADAPTERS
    rng = random.Random(args.seed)
    start = time.monotonic()
    starting_hashes = fingerprints()
    corpus = [c for c in cases() if c.adapter in adapters] if args.corpus else []
    if args.replay:
        if args.replay.is_dir():
            record = json.loads((args.replay / "case.json").read_text())
            corpus = [load_case(record, args.replay, 0, args.adapter)]
        else:
            corpus = [Case("replay", args.adapter, args.replay.read_bytes(), "bounded")]
    initial = (
        seed_corpus(adapters, args.output / "seeds", args.seed_corpus)
        if not corpus
        else {}
    )
    (args.output / "run.json").write_text(
        json.dumps(
            {
                "seed": args.seed,
                "adapters": adapters,
                "iterations": args.iterations,
                "seconds": args.seconds,
                "sha256": starting_hashes,
                "seed_corpus": "seeds" if initial else None,
            },
            indent=2,
        )
    )
    counts, findings, total = {}, 0, 0
    seen = set()
    with (args.output / "results.jsonl").open("w") as log:
        while True:
            if corpus:
                if total >= len(corpus):
                    break
                case = corpus[total]
                auto = args.auto
            else:
                if (args.seconds is None and total >= args.iterations) or (
                    args.seconds is not None
                    and time.monotonic() - start >= args.seconds
                ):
                    break
                adapter = adapters[total % len(adapters)]
                case = mutate_case(
                    rng.choice(initial[adapter]), rng, f"mutation-{args.seed}-{total}"
                )
                auto = bool(total % 2)
            result = run_case(case, auto=auto)
            counts[result["outcome"]] = counts.get(result["outcome"], 0) + 1
            total += 1
            if not result["passed"]:
                findings += 1
                key = (
                    case.adapter,
                    result["outcome"],
                    result.get("exception"),
                    result.get("phase"),
                )
                # Retain every failure, minimize once per signature to bound campaign overhead.
                digest = result["sha256"]
                directory = args.output / "findings" / digest
                directory.mkdir(parents=True, exist_ok=True)
                (directory / "input.bin").write_bytes(case.data)
                (directory / "case.json").write_text(
                    json.dumps(case_record(case, directory, 0), indent=2)
                )
                result["reproduce"] = (
                    f"python -m security.fuzz --adapter {case.adapter} --replay {directory} --output replay"
                    + (" --auto" if auto else "")
                )
                if args.minimize and key not in seen:
                    minimal, attempts = minimize(case, result)
                    (directory / "minimized.bin").write_bytes(minimal)
                    minimal_directory = directory / "minimized"
                    minimal_directory.mkdir(exist_ok=True)
                    minimal_case = replace(
                        case,
                        data=minimal,
                        parts=((case.parts[0][0], minimal), *case.parts[1:])
                        if case.parts
                        else (),
                    )
                    (minimal_directory / "case.json").write_text(
                        json.dumps(
                            case_record(minimal_case, minimal_directory, 0), indent=2
                        )
                    )
                    result["minimized_reproduce"] = (
                        f"python -m security.fuzz --adapter {case.adapter} --replay {minimal_directory} --output replay-minimized"
                        + (" --auto" if auto else "")
                    )
                    result["minimization_attempts"] = attempts
                seen.add(key)
                (directory / "result.json").write_text(json.dumps(result, indent=2))
            log.write(json.dumps(result) + "\n")
            log.flush()
    ending_hashes = fingerprints()
    summary = {
        "cases": total,
        "findings": findings,
        "outcomes": counts,
        "elapsed_seconds": time.monotonic() - start,
        "seed": args.seed,
        "platform": platform.platform(),
        "python": sys.version,
        "versions": {
            p: importlib.metadata.version(p)
            for p in (
                "liuxin-alpha-plugins",
                "pycdlib",
                "hypothesis",
                "rarfile",
                "py7zr",
                "cryptography",
            )
        },
        "decoders": decoder_records(),
        "sha256": starting_hashes,
        "sha256_end": ending_hashes,
        "code_unchanged": starting_hashes == ending_hashes,
        "seed_corpus": "seeds" if initial else None,
        "limits": {
            "wall_seconds": 10,
            "cpu_seconds": 5,
            "memory_mib": 512,
            "output_mib": 64,
        },
        "adapter": args.adapter,
        "corpus": args.corpus,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
