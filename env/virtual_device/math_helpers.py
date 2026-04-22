import random


def noise(base: float, spread: float) -> float:
    """
    Generate a random value around a base with a specified spread.
    - base: The central value around which to generate noise.
    - spread: The maximum deviation from the base value.
    """
    return base + (random.random() - 0.5) * spread * 2


def clamp(v: float, lo: float, hi: float) -> float:
    """
    Clamp a value between a lower and upper bound.
    - v: The value to clamp.
    - lo: The lower bound.
    - hi: The upper bound.
    """
    return max(lo, min(hi, v))
