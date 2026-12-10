"""Normalização de CPF."""

import re


def normalize_cpf(value: str) -> str:
    return re.sub(r"\D", "", value or "")
