"""
GUARDIAN -- Pillar 3, second model: an LSTM sequence predictor.

For each actor, the behavioural feature vector of the next 5-minute window is
predicted from the previous few windows. A window whose real behaviour is far from
what the LSTM expected (large prediction error) is flagged. This captures
sequence-level surprises that the Isolation Forest, which looks at single windows
in isolation, can miss.

The LSTM (one layer, forget-gate bias initialised to 1, Adam, gradient clipping) is
implemented directly in NumPy so that no deep-learning framework has to be installed.
tests/test_guardian.py verifies the hand-written backpropagation against numerical
gradients.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np


def _sigmoid(x):
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30, 30)))


class LSTMPredictor:
    def __init__(self, n_features: int, hidden: int = 8, seed: int = 42):
        rng = np.random.default_rng(seed)
        F, H = n_features, hidden
        k = 1.0 / np.sqrt(H)
        self.F, self.H = F, H
        self.W = rng.uniform(-k, k, (F + H, 4 * H))
        self.b = np.zeros(4 * H)
        self.b[H:2 * H] = 1.0                      # forget gate bias
        self.Wo = rng.uniform(-k, k, (H, F))
        self.bo = np.zeros(F)

    def params(self):
        return [self.W, self.b, self.Wo, self.bo]

    def forward(self, X):
        """X: (N, T, F). Returns prediction (N, F), last hidden state, cache."""
        N, T, _ = X.shape
        H = self.H
        h, c, cache = np.zeros((N, H)), np.zeros((N, H)), []
        for t in range(T):
            z = np.concatenate([X[:, t, :], h], axis=1)
            a = z @ self.W + self.b
            i, f = _sigmoid(a[:, :H]), _sigmoid(a[:, H:2 * H])
            g, o = np.tanh(a[:, 2 * H:3 * H]), _sigmoid(a[:, 3 * H:])
            c_new = f * c + i * g
            tanh_c = np.tanh(c_new)
            cache.append((z, i, f, g, o, c, tanh_c))
            h, c = o * tanh_c, c_new
        return h @ self.Wo + self.bo, h, cache

    def loss(self, X, target):
        y, _, _ = self.forward(X)
        return float(np.mean((y - target) ** 2))

    def gradients(self, X, target):
        N, T, _ = X.shape
        y, h_last, cache = self.forward(X)
        dy = 2.0 * (y - target) / (N * self.F)
        dWo, dbo = h_last.T @ dy, dy.sum(axis=0)
        dh, dc = dy @ self.Wo.T, np.zeros((N, self.H))
        dW, db = np.zeros_like(self.W), np.zeros_like(self.b)
        for t in reversed(range(T)):
            z, i, f, g, o, c_prev, tanh_c = cache[t]
            do = dh * tanh_c
            dc = dc + dh * o * (1.0 - tanh_c ** 2)
            da = np.concatenate([dc * g * i * (1 - i), dc * c_prev * f * (1 - f),
                                 dc * i * (1 - g ** 2), do * o * (1 - o)], axis=1)
            dW += z.T @ da
            db += da.sum(axis=0)
            dh = (da @ self.W.T)[:, self.F:]
            dc = dc * f
        return [dW, db, dWo, dbo]

    def fit(self, X, target, epochs: int = 200, lr: float = 0.02, clip: float = 5.0):
        m = [np.zeros_like(p) for p in self.params()]
        v = [np.zeros_like(p) for p in self.params()]
        for step in range(1, epochs + 1):
            grads = self.gradients(X, target)
            norm = np.sqrt(sum(float(np.sum(g ** 2)) for g in grads))
            scale = clip / norm if norm > clip else 1.0
            for k, (p, g) in enumerate(zip(self.params(), grads)):
                g = g * scale
                m[k] = 0.9 * m[k] + 0.1 * g
                v[k] = 0.999 * v[k] + 0.001 * g * g
                p -= lr * (m[k] / (1 - 0.9 ** step)) / (np.sqrt(v[k] / (1 - 0.999 ** step)) + 1e-8)
        return self

    def errors(self, X, target):
        y, _, _ = self.forward(X)
        return np.mean((y - target) ** 2, axis=1)


def _matrix(windows: List[dict], features: List[str]) -> np.ndarray:
    M = np.array([[w[f] for f in features] for w in windows], dtype=float)
    M = np.log1p(np.maximum(M, 0.0))
    mu, sd = M.mean(axis=0), M.std(axis=0)
    sd[sd < 1e-6] = 1.0
    return (M - mu) / sd


MAX_TRAIN = 100_000     # training sequences; the full-batch NumPy trainer needs memory and time proportional to this


def score_windows(windows: List[dict], features: List[str], seq_len: int = 4, min_windows: int = 30,
                  epochs: int = 200, seed: int = 42,
                  max_train: int = MAX_TRAIN) -> Tuple[Optional[Dict[int, float]], float, str]:
    """Returns ({window_index: prediction_error}, threshold, note). The dict is None when skipped.

    With more than max_train sequences the model is trained on a seeded random sample of that size, then every
    window is scored; the note says so, so a reported result states how the model was fitted."""
    if len(windows) < min_windows:
        return None, 0.0, f"LSTM skipped: needs at least {min_windows} windows, found {len(windows)}."
    M = _matrix(windows, features)
    by_actor: Dict[str, List[int]] = {}
    for idx, w in enumerate(windows):
        by_actor.setdefault(w["actor"], []).append(idx)
    seqs, targets, owners = [], [], []
    for idxs in by_actor.values():
        for p in range(1, len(idxs)):
            hist = idxs[max(0, p - seq_len):p]
            hist = [hist[0]] * (seq_len - len(hist)) + hist
            seqs.append(M[hist])
            targets.append(M[idxs[p]])
            owners.append(idxs[p])
    if len(seqs) < min_windows // 2:
        return None, 0.0, "LSTM skipped: not enough consecutive windows per actor."
    X, Y = np.stack(seqs), np.stack(targets)
    note = "LSTM scored."
    if len(X) > max_train:
        pick = np.random.default_rng(seed).choice(len(X), size=max_train, replace=False)
        model = LSTMPredictor(len(features), hidden=8, seed=seed).fit(X[pick], Y[pick], epochs=epochs)
        note = f"LSTM scored every window after training on a random sample of {max_train} of {len(X)} sequences."
    else:
        model = LSTMPredictor(len(features), hidden=8, seed=seed).fit(X, Y, epochs=epochs)
    err = np.concatenate([model.errors(X[i:i + 50_000], Y[i:i + 50_000]) for i in range(0, len(X), 50_000)])
    med = float(np.median(err))
    mad = float(np.median(np.abs(err - med))) * 1.4826
    threshold = max(med + 12.0 * max(mad, 1e-6), float(np.percentile(err, 99)))
    return dict(zip(owners, map(float, err))), threshold, note
