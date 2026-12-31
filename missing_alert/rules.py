"""Compile a deliberately limited Sigma correlation profile. Fail on unsupported syntax."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

import yaml

from .schema import unique

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules"


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return unique(self.construct_pairs(node, deep=deep))


@dataclass(frozen=True)
class Rule:
    key: str
    title: str
    source: str
    tactic: str
    technique: str
    selection: dict
    groups: tuple[str, ...]
    distinct: str | None
    seconds: int
    threshold: int


def require(check):
    if not check:
        raise ValueError("Unsupported or invalid rule structure")


def compile_pair(base, meta):
    require(set(base) == {"title", "name", "logsource", "detection"})
    require(set(meta) == {"title", "name", "tags", "correlation"})
    require(set(base["logsource"]) == {"service"})
    require(set(base["detection"]) == {"selection", "condition"})
    require(base["detection"]["condition"] == "selection")
    selection = base["detection"]["selection"]
    require(isinstance(selection, dict) and selection)
    require(all(type(v) is int and 0 <= v < 2**53 or
                type(v) is str and v and not any(c in v for c in r"*?\%")
                for v in selection.values()))
    corr = meta["correlation"]
    require(set(corr) == {"type", "rules", "group-by", "timespan", "condition"})
    require(corr["rules"] == [base["name"]])
    require(corr["type"] in ("event_count", "value_count"))
    cond = dict(corr["condition"])
    distinct = cond.pop("field") if corr["type"] == "value_count" else None
    require(len(cond) == 1)
    op, n = next(iter(cond.items()))
    require(op in ("gt", "gte") and type(n) is int and 1 <= n <= 100000)
    timespan = re.fullmatch(r"([1-9]\d{0,4})([smh])", corr["timespan"])
    require(timespan)
    seconds = int(timespan[1]) * {"s": 1, "m": 60, "h": 3600}[timespan[2]]
    groups = corr["group-by"]
    require(isinstance(groups, list) and groups and len(set(groups)) == len(groups))
    fields = [*selection, *groups, base["logsource"]["service"], base["name"], meta["name"]]
    if corr["type"] == "value_count":
        fields.append(distinct)
    require(all(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", f) for f in fields))
    require(isinstance(meta["tags"], list) and len(meta["tags"]) == 2)
    tactic, technique = meta["tags"]
    require(re.fullmatch(r"attack\.[a-z_]+", tactic))
    require(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", technique))
    require(isinstance(meta["title"], str) and 1 <= len(meta["title"]) <= 100)
    return Rule(meta["name"], meta["title"], base["logsource"]["service"],
                tactic[7:].replace("_", " ").title(), technique[7:].upper(),
                selection, tuple(groups), distinct, seconds, n + int(op == "gt"))


def load(directory=RULES):
    compiled = {}
    digest = hashlib.sha256()
    for path in sorted(directory.glob("*.yml")):
        data = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(data)
        try:
            base, meta = yaml.load_all(data, Loader=Loader)
            rule = compile_pair(base, meta)
            require(rule.key == path.stem and rule.key not in compiled)
        except (KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
            raise ValueError(f"Invalid detection file {path.name}") from exc
        compiled[rule.key] = rule
    if not compiled:
        raise ValueError("No rules found")
    return compiled, digest.hexdigest()
