"""A saved seed corpus must reproduce input bytes without rebuilding timed fixtures."""

import hashlib
import json

import pytest

from security import fuzz


def test_saved_seed_corpus_replays_all_formats(tmp_path, monkeypatch):
    first, second = tmp_path / "first", tmp_path / "second"
    arguments = ["--iterations", "18", "--seed", "2026121602"]
    assert fuzz.main([*arguments, "--output", str(first)]) == 0

    def refuse_regeneration(adapter):
        pytest.fail("Replay rebuilt timestamp-dependent seed fixtures")

    monkeypatch.setattr(fuzz, "seed_cases", refuse_regeneration)
    assert (
        fuzz.main(
            [*arguments, "--seed-corpus", str(first / "seeds"), "--output", str(second)]
        )
        == 0
    )
    runs = []
    for directory in (first, second):
        rows = [
            json.loads(line)
            for line in (directory / "results.jsonl").read_text().splitlines()
        ]
        runs.append([(row["adapter"], row["auto"], row["sha256"]) for row in rows])
    assert runs[0] == runs[1]
    assert set(row[0] for row in runs[0]) == set(fuzz.ADAPTERS)


def test_seed_corpus_tampering_rejected_before_workers_start(tmp_path, monkeypatch):
    corpus = tmp_path / "seeds"
    fuzz.seed_corpus(("gzip",), corpus)
    (corpus / "gzip/0.bin").write_bytes(b"changed")
    with pytest.raises(ValueError, match="checksum"):
        fuzz.seed_corpus(("gzip",), tmp_path / "copy", corpus)


def test_existing_campaign_is_not_overwritten(tmp_path):
    log = tmp_path / "results.jsonl"
    log.write_text("preserve my results")
    original = hashlib.sha256(log.read_bytes()).digest()
    with pytest.raises(SystemExit):
        fuzz.main(["--output", str(tmp_path)])
    assert hashlib.sha256(log.read_bytes()).digest() == original
