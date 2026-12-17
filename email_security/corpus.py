"""Prepare text-only research records from fixed, checksum-verified sources."""
from collections import Counter, defaultdict
import csv
import hashlib
import json
import re
from shutil import copyfileobj
from urllib.request import urlopen


MIRROR = "https://huggingface.co/datasets/kudzaiprichard/aura-phishing-email-corpus/resolve/main"
SOURCES = {
    "Nazario_5.csv": "45db8330ea4aabbf72f5199949ae03e5",
    "SpamAssasin.csv": "d921e0b2333bfaa058bd38193e6b3fbd",
}


def download(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name, digest in SOURCES.items():
        path = directory / name
        if path.exists() and checksum(path) == digest:
            continue
        partial = path.with_suffix(".partial")
        try:
            with urlopen(f"{MIRROR}/{name}", timeout=120) as response, partial.open("wb") as stream:
                copyfileobj(response, stream)
            if checksum(partial) != digest:
                raise ValueError(f"{name} does not match its published checksum.")
            partial.replace(path)
        finally:
            partial.unlink(missing_ok=True)


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "md5").hexdigest()


def model_text(subject, body):
    text = subject[:2000] + "\n" + body[:16_000]
    text = re.sub(r"(?im)^(?:from|to|date|message-id|received|x-[\w-]+|subject|return-path|mime-version|content-[\w-]+)\s*:.*$", " ", text)
    text = re.sub(r"(?i)https?://[^\s<>]+", " urltoken ", text)
    text = re.sub(r"(?i)[\w.!#$%&'*+/=?^_{|}~-]+@[\w.-]+\.[a-z]{2,}", " addresstoken ", text)
    text = re.sub(r"<[^<>\n]{1,180}>", " ", text)
    text = re.sub(r"\d+", "0", text.casefold())
    return " ".join(text.split())


def fingerprint(words):
    shingles = set(zip(words, words[1:], words[2:]))
    if not shingles:
        return None
    votes = [0] * 64
    for shingle in shingles:
        value = int.from_bytes(hashlib.blake2b(" ".join(shingle).encode(), digest_size=8).digest())
        for bit in range(64):
            votes[bit] += 1 if value & (1 << bit) else -1
    return sum(1 << bit for bit, vote in enumerate(votes) if vote > 0)


def prepare(corpus, output):
    csv.field_size_limit(10_000_000)
    by_exact = {}
    conflicting = set()
    excluded = Counter()
    for source in SOURCES:
        with (corpus / source).open(encoding="utf-8-sig", errors="replace", newline="") as stream:
            reader = csv.DictReader(stream)
            if not {"subject", "body", "label"} <= set(reader.fieldnames or ()):
                raise ValueError(f"Unexpected corpus schema for {source}.")
            for row in reader:
                if row.get("label") not in {"0", "1"}:
                    excluded["unrecognized_label"] += 1
                    continue
                label = int(row["label"])
                if source == "SpamAssasin.csv" and label:
                    excluded["generic_spam_positive_excluded"] += 1
                    continue
                subject, body = row.get("subject") or "", row.get("body") or ""
                text = model_text(subject, body)
                if not text or "folder internal data" in text[:200]:
                    excluded["empty_or_corpus_control"] += 1
                    continue
                digest = hashlib.sha256(text.encode()).hexdigest()
                if digest in by_exact:
                    excluded["exact_duplicates"] += 1
                    if by_exact[digest]["label"] != label:
                        conflicting.add(digest)
                    continue
                by_exact[digest] = {"subject": subject[:2000], "body": body[:16_000], "label": label, "source": source}
    bands = defaultdict(list)
    partitions = {"train": [], "test": []}
    for digest, sample in sorted(by_exact.items()):
        if digest in conflicting:
            excluded["conflicting_exact_labels"] += 1
            continue
        value = fingerprint(model_text(sample["subject"], sample["body"]).split()[:650])
        if value is not None:
            keys = [(index, (value >> (8 * index)) & 255) for index in range(8)]
            if any((value ^ old).bit_count() <= 5 for key in keys for old in bands[key]):
                excluded["near_duplicates"] += 1
                continue
            for key in keys:
                bands[key].append(value)
        held_out = (int(digest[:8], 16) % 5 == 0 if sample["label"] else sample["source"] == "SpamAssasin.csv")
        partitions["test" if held_out else "train"].append(sample)
    output.mkdir(parents=True, exist_ok=True)
    counts = {}
    for name, records in partitions.items():
        with (output / f"{name}.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for record in records:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        counts[name] = dict(Counter(f"{record['source']}:{record['label']}" for record in records))
    return {"counts": counts, "excluded": dict(excluded), "source_checksums": SOURCES}
