"""
Anomaly detection engine for network traffic.

Uses Isolation Forest (unsupervised) to flag traffic records that deviate
from learned normal behavior — no labeled attack data required.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder, StandardScaler


# Risk level thresholds, applied to the normalized anomaly score (0-1)
RISK_THRESHOLDS = {
    "Low": (0.0, 0.40),
    "Medium": (0.40, 0.65),
    "High": (0.65, 0.85),
    "Critical": (0.85, 1.01),  # 1.01 to make the top edge inclusive
}


def assign_risk_level(score: float) -> str:
    """Map a normalized anomaly score (0-1) to a risk category."""
    for level, (low, high) in RISK_THRESHOLDS.items():
        if low <= score < high:
            return level
    return "Critical"


class TrafficAnomalyDetector:
    """
    Wraps Isolation Forest with preprocessing suited to network flow data.

    Numeric columns are scaled; categorical columns (protocol, service, etc.)
    are label-encoded. Identifier-like columns (IPs, timestamps) are excluded
    from the feature set automatically but kept in the output for context.
    """

    # Columns that look like identifiers/metadata, never used as ML features
    DEFAULT_EXCLUDE = {
        "timestamp", "ts", "src_ip", "dst_ip", "id", "uid",
        "src_port", "dst_port", "index",
    }

    def __init__(self, contamination: float = 0.05, n_estimators: int = 150,
                 random_state: int = 42):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model: IsolationForest | None = None
        self.scaler = StandardScaler()
        self.encoders: dict[str, LabelEncoder] = {}
        self.feature_columns: list[str] = []

    def _select_feature_columns(self, df: pd.DataFrame) -> list[str]:
        return [c for c in df.columns if c.lower() not in self.DEFAULT_EXCLUDE]

    def _build_feature_matrix(self, df: pd.DataFrame, fit: bool) -> pd.DataFrame:
        feat = df[self.feature_columns].copy()

        for col in feat.columns:
            if feat[col].dtype == object:
                if fit:
                    le = LabelEncoder()
                    feat[col] = le.fit_transform(feat[col].astype(str))
                    self.encoders[col] = le
                else:
                    le = self.encoders.get(col)
                    if le is None:
                        feat[col] = 0
                    else:
                        # Handle unseen categories gracefully at inference time
                        known = set(le.classes_)
                        feat[col] = feat[col].astype(str).apply(
                            lambda v: v if v in known else le.classes_[0]
                        )
                        feat[col] = le.transform(feat[col])

        feat = feat.apply(pd.to_numeric, errors="coerce")
        feat = feat.fillna(feat.median(numeric_only=True)).fillna(0)
        return feat

    def fit_predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Fit the model on the given traffic data and return the original
        DataFrame enriched with anomaly_score, risk_level, and is_anomaly.

        Designed for the common "score the dataset you trained on" workflow
        used in exploratory traffic analysis.
        """
        self.feature_columns = self._select_feature_columns(df)
        if not self.feature_columns:
            raise ValueError(
                "No usable feature columns found. Provide at least one "
                "numeric or categorical column besides IPs/timestamps."
            )

        feat = self._build_feature_matrix(df, fit=True)
        feat_scaled = self.scaler.fit_transform(feat)

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(feat_scaled)

        raw_scores = -self.model.score_samples(feat_scaled)  # higher = more anomalous
        norm_scores = self._normalize(raw_scores)

        result = df.copy()
        result["anomaly_score"] = norm_scores.round(4)
        result["risk_level"] = result["anomaly_score"].apply(assign_risk_level)
        result["is_anomaly"] = self.model.predict(feat_scaled) == -1
        return result

    @staticmethod
    def _normalize(scores: np.ndarray) -> np.ndarray:
        """Min-max normalize raw Isolation Forest scores into [0, 1]."""
        lo, hi = scores.min(), scores.max()
        if hi - lo < 1e-9:
            return np.zeros_like(scores)
        return (scores - lo) / (hi - lo)

    def summary(self, scored_df: pd.DataFrame) -> dict:
        """Quick-glance stats for the dashboard header."""
        total = len(scored_df)
        n_anom = int(scored_df["is_anomaly"].sum())
        return {
            "total_records": total,
            "anomalies_flagged": n_anom,
            "anomaly_rate_pct": round(100 * n_anom / total, 2) if total else 0.0,
            "risk_level_counts": scored_df["risk_level"]
                .value_counts()
                .reindex(["Low", "Medium", "High", "Critical"], fill_value=0)
                .to_dict(),
        }
