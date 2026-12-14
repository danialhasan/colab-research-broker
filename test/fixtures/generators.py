"""Test-only subset of the prng-forensics generator interface."""

import numpy as np


def generate_stream(engine, seed, length):
    if engine == "numpy_mt19937_randn":
        return np.random.RandomState(seed).randn(length)
    if engine == "r_mt19937_runif":
        # R warms up its seed 50 times, then reserves one word for the index.
        state = []
        for i in range(51 + 624):
            seed = (69069 * seed + 1) % (2**32)
            if i >= 51:
                state.append(seed)
        rng = np.random.RandomState(0)
        rng.set_state(("MT19937", state, 624, 0, 0.0))
        return rng.randint(0, 2**32, size=length, dtype=np.uint32) / float(2**32)
    raise ValueError(f"Unsupported test engine: {engine}")
