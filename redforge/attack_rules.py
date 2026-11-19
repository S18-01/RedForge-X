from pathlib import Path
from typing import Any

import yaml


RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "attack_rules.yaml"


def load_attack_rules(path: Path = RULES_PATH) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as file:
        data = yaml.safe_load(file)

    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("Invalid attack rules YAML format")

    return data["rules"]


def match_attack_rules(
    title: str,
    description: str = "",
    rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    if rules is None:
        rules = load_attack_rules()

    searchable_text = f"{title or ''} {description or ''}".casefold()
    matches = []

    for rule in rules:
        keywords = rule.get("keywords", [])

        matched = any(
            isinstance(keyword, str) and keyword.casefold() in searchable_text
            for keyword in keywords
        )

        if rule.get("id") == "web_rce":
            web_context = any(
                term in searchable_text
                for term in ("http", "web", "apache", "nginx", "application")
            )
            matched = matched and web_context

        if matched:
            matches.append(
                {
                    "rule_id": rule["id"],
                    "name": rule["name"],
                    "technique": rule["technique"],
                    "access": rule["access"],
                    "base_probability": rule["base_probability"],
                }
            )

    return matches
