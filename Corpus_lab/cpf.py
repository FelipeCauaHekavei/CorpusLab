"""Validação e normalização de CPF."""

import re


def normalize_cpf(value: str) -> str:
    return re.sub(r"\D", "", value or "")


def is_valid_cpf(value: str) -> bool:
    cpf = normalize_cpf(value)
    if len(cpf) != 11 or cpf == cpf[0] * 11:
        return False

    for digit_index in (9, 10):
        expected = sum(
            int(cpf[position]) * weight
            for position, weight in enumerate(range(digit_index + 1, 1, -1))
        )
        remainder = (expected * 10) % 11
        if remainder == 10:
            remainder = 0
        if int(cpf[digit_index]) != remainder:
            return False
    return True
