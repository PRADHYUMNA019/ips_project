"""Unified model interface for Track B compact classifiers & anomaly detectors (Prompt 13 B2)."""

from __future__ import annotations

import io
import os
import pickle  # noqa: S403
import tempfile
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import torch
import torch.nn as nn
from onnxruntime.quantization import QuantType, quantize_dynamic
from river import tree
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.svm import LinearSVC

torch.set_num_threads(4)


class _SmallMLP(nn.Module):
    def __init__(self, in_dim: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


class _TabularAE(nn.Module):
    def __init__(self, in_dim: int) -> None:
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(in_dim, 24), nn.ReLU(), nn.Linear(24, 8), nn.ReLU())
        self.dec = nn.Sequential(nn.Linear(8, 24), nn.ReLU(), nn.Linear(24, in_dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.dec(self.enc(x))


def _export_and_quantize_onnx(module: nn.Module, in_dim: int, tag: str) -> tuple[bytes, ort.InferenceSession, int]:
    """Export PyTorch module to ONNX + dynamic INT8 and return raw INT8 bytes + ORT session + param count."""
    module.eval()
    params = int(sum(p.numel() for p in module.parameters()))
    dummy = torch.zeros(1, in_dim, dtype=torch.float32)
    with tempfile.TemporaryDirectory(prefix=f"ips_tb_{tag}_") as td:
        fp32_path = Path(td) / f"{tag}_fp32.onnx"
        int8_path = Path(td) / f"{tag}_int8.onnx"
        torch.onnx.export(
            module,
            (dummy,),
            str(fp32_path),
            input_names=["input"],
            output_names=["output"],
            dynamic_axes={"input": {0: "batch"}, "output": {0: "batch"}},
            opset_version=17,
            dynamo=False,
        )
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(int8_path),
            weight_type=QuantType.QInt8,
            extra_options={"MatMulConstBOnly": True},
        )
        int8_bytes = int8_path.read_bytes()
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    sess = ort.InferenceSession(int8_bytes, sess_options=opts, providers=["CPUExecutionProvider"])
    return int8_bytes, sess, params


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30.0, 30.0)))


def _serialized_size_bytes(obj: Any) -> int:
    buf = io.BytesIO()
    pickle.dump(obj, buf)
    return buf.tell()


class TrackBModel:
    """Common interface for all Track B supervised and unsupervised models."""

    name: str = "base"
    kind: str = "supervised"  # "supervised" or "anomaly"
    model_size_bytes: int = 0
    param_count: int = 0

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        raise NotImplementedError

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        raise NotImplementedError

    def score_proba(self, X: np.ndarray) -> np.ndarray:
        return np.clip(self.raw_score(X), 0.0, 1.0)


class RandomForestTrackB(TrackBModel):
    name = "RandomForest"
    kind = "supervised"

    def __init__(self, seed: int = 42, n_estimators: int = 100, max_depth: int = 12) -> None:
        self.clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight="balanced",
            random_state=seed,
            n_jobs=min(4, os.cpu_count() or 1),
        )

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        self.clf.fit(X_train, y_train)
        self.model_size_bytes = _serialized_size_bytes(self.clf)
        self.param_count = int(sum(est.tree_.node_count for est in self.clf.estimators_))

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        return self.clf.predict_proba(X)[:, 1].astype(np.float64)


class LinearSVMTrackB(TrackBModel):
    name = "LinearSVM"
    kind = "supervised"

    def __init__(self, seed: int = 42, c_val: float = 1.0) -> None:
        base = LinearSVC(C=c_val, class_weight="balanced", max_iter=3000, random_state=seed, dual="auto")
        self.clf = CalibratedClassifierCV(base, cv=3)

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        self.clf.fit(X_train, y_train)
        self.model_size_bytes = _serialized_size_bytes(self.clf)
        self.param_count = int(X_train.shape[1] + 1)

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        return self.clf.predict_proba(X)[:, 1].astype(np.float64)


class HoeffdingTreeTrackB(TrackBModel):
    name = "HoeffdingTree"
    kind = "supervised"

    def __init__(self, max_fit_rows: int = 40_000, seed: int = 42) -> None:
        self.max_fit_rows = max_fit_rows
        self.seed = seed
        self.clf = tree.HoeffdingTreeClassifier(grace_period=200, delta=1e-5)

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        n = len(X_train)
        idx = np.arange(n)
        if n > self.max_fit_rows:
            idx = np.linspace(0, n - 1, self.max_fit_rows, dtype=np.int64)
        for i in idx:
            row_dict = {j: float(X_train[i, j]) for j in range(X_train.shape[1])}
            self.clf.learn_one(row_dict, int(y_train[i]))
        self.model_size_bytes = _serialized_size_bytes(self.clf)
        self.param_count = int(self.clf.n_nodes)

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        out = np.zeros(len(X), dtype=np.float64)
        cols = range(X.shape[1])
        for i in range(len(X)):
            row = X[i]
            probs = self.clf.predict_proba_one({j: float(row[j]) for j in cols})
            out[i] = float(probs.get(1, 0.0))
        return out


class SmallNNONNXTrackB(TrackBModel):
    name = "SmallNN_INT8"
    kind = "supervised"

    def __init__(self, seed: int = 42, epochs: int = 12, batch_size: int = 256) -> None:
        self.seed = seed
        self.epochs = epochs
        self.batch_size = batch_size
        self.sess: ort.InferenceSession | None = None
        self.int8_bytes: bytes = b""

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        torch.manual_seed(self.seed)
        in_dim = X_train.shape[1]
        model = _SmallMLP(in_dim)
        pos = max(1.0, float(np.sum(y_train == 1)))
        neg = max(1.0, float(np.sum(y_train == 0)))
        pos_w = torch.tensor([min(20.0, neg / pos)], dtype=torch.float32)
        crit = nn.BCEWithLogitsLoss(pos_weight=pos_w)
        opt = torch.optim.Adam(model.parameters(), lr=3e-3)

        Xt = torch.from_numpy(X_train.astype(np.float32))
        yt = torch.from_numpy(y_train.astype(np.float32)).unsqueeze(1)
        n = len(Xt)
        gen = torch.Generator().manual_seed(self.seed)
        model.train()
        for _ in range(self.epochs):
            perm = torch.randperm(n, generator=gen)
            for s in range(0, n, self.batch_size):
                bi = perm[s : s + self.batch_size]
                opt.zero_grad()
                loss = crit(model(Xt[bi]), yt[bi])
                loss.backward()
                opt.step()

        self.int8_bytes, self.sess, self.param_count = _export_and_quantize_onnx(model, in_dim, "smallnn")
        self.model_size_bytes = len(self.int8_bytes)

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        if self.sess is None:
            raise RuntimeError("SmallNNONNXTrackB not fitted")
        logits = self.sess.run(None, {"input": X.astype(np.float32)})[0].reshape(-1)
        return _sigmoid(logits.astype(np.float64))


class _CalibratedAnomalyBase(TrackBModel):
    kind = "anomaly"

    def __init__(self) -> None:
        self._cal_center: float = 0.0
        self._cal_scale: float = 1.0

    def fit_score_calibrator(self, benign_val_scores: np.ndarray) -> None:
        """Fit monotonic sigmoid mapping using ONLY benign validation scores (p95 -> 0.5, scale from IQR/spread)."""
        p50 = float(np.median(benign_val_scores))
        p95 = float(np.quantile(benign_val_scores, 0.95))
        p99 = float(np.quantile(benign_val_scores, 0.99))
        self._cal_center = p99
        self._cal_scale = max(1e-5, (p99 - p50) / 3.0 if p99 > p50 else abs(p95) * 0.1 + 1e-4)

    def score_proba(self, X: np.ndarray) -> np.ndarray:
        raw = self.raw_score(X)
        return _sigmoid((raw - self._cal_center) / self._cal_scale)


class IsolationForestTrackB(_CalibratedAnomalyBase):
    name = "IsolationForest"

    def __init__(self, seed: int = 42, n_estimators: int = 100) -> None:
        super().__init__()
        self.clf = IsolationForest(
            n_estimators=n_estimators,
            max_samples=256,
            contamination="auto",
            random_state=seed,
            n_jobs=min(4, os.cpu_count() or 1),
        )

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        X_ben = X_train[y_train == 0]
        if len(X_ben) == 0:
            raise ValueError("IsolationForest requires benign rows (y == 0) in train")
        self.clf.fit(X_ben)
        self.model_size_bytes = _serialized_size_bytes(self.clf)
        self.param_count = int(sum(est.tree_.node_count for est in self.clf.estimators_))
        if X_val is not None and y_val is not None and (y_val == 0).any():
            self.fit_score_calibrator(self.raw_score(X_val[y_val == 0]))
        else:
            self.fit_score_calibrator(self.raw_score(X_ben))

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        return (-self.clf.score_samples(X)).astype(np.float64)


class AutoencoderONNXTrackB(_CalibratedAnomalyBase):
    name = "Autoencoder_INT8"

    def __init__(self, seed: int = 42, epochs: int = 12, batch_size: int = 256) -> None:
        super().__init__()
        self.seed = seed
        self.epochs = epochs
        self.batch_size = batch_size
        self.sess: ort.InferenceSession | None = None
        self.int8_bytes: bytes = b""

    def fit(self, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray | None = None, y_val: np.ndarray | None = None) -> None:
        X_ben = X_train[y_train == 0].astype(np.float32)
        if len(X_ben) == 0:
            raise ValueError("Autoencoder requires benign rows (y == 0) in train")
        torch.manual_seed(self.seed)
        in_dim = X_ben.shape[1]
        model = _TabularAE(in_dim)
        opt = torch.optim.Adam(model.parameters(), lr=3e-3)
        crit = nn.MSELoss()
        Xt = torch.from_numpy(X_ben)
        gen = torch.Generator().manual_seed(self.seed)
        model.train()
        for _ in range(self.epochs):
            perm = torch.randperm(len(Xt), generator=gen)
            for s in range(0, len(Xt), self.batch_size):
                bi = perm[s : s + self.batch_size]
                opt.zero_grad()
                recon = model(Xt[bi])
                loss = crit(recon, Xt[bi])
                loss.backward()
                opt.step()

        self.int8_bytes, self.sess, self.param_count = _export_and_quantize_onnx(model, in_dim, "ae_tb")
        self.model_size_bytes = len(self.int8_bytes)
        if X_val is not None and y_val is not None and (y_val == 0).any():
            self.fit_score_calibrator(self.raw_score(X_val[y_val == 0]))
        else:
            self.fit_score_calibrator(self.raw_score(X_ben))

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        if self.sess is None:
            raise RuntimeError("AutoencoderONNXTrackB not fitted")
        Xf = X.astype(np.float32)
        recon = self.sess.run(None, {"input": Xf})[0].astype(np.float32)
        return np.mean((Xf - recon) ** 2, axis=1).astype(np.float64)
