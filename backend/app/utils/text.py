from __future__ import annotations

import math
import re


CONFUSABLE_MAP = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
}


def levenshtein_distance(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)

    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            replace_cost = previous[j - 1] + (left_char != right_char)
            current.append(min(insert_cost, delete_cost, replace_cost))
        previous = current
    return previous[-1]


def normalize_confusables(value: str) -> str:
    normalized = value.lower()
    for source, target in CONFUSABLE_MAP.items():
        normalized = normalized.replace(source, target)
    normalized = normalized.replace("rn", "m")
    normalized = normalized.replace("vv", "w")
    normalized = normalized.replace("cl", "d")
    return normalized


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies = {char: value.count(char) / len(value) for char in set(value)}
    return -sum(probability * math.log2(probability) for probability in frequencies.values())


def looks_random(value: str) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", value.lower())
    if len(compact) < 14:
        return False
    return shannon_entropy(compact) > 3.3


def find_keyword_offsets(text: str, keyword: str) -> list[tuple[int, int]]:
    matches: list[tuple[int, int]] = []
    lower_text = text.lower()
    start = 0
    while True:
        index = lower_text.find(keyword.lower(), start)
        if index == -1:
            return matches
        matches.append((index, index + len(keyword)))
        start = index + len(keyword)
