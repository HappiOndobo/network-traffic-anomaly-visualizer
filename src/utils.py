"""Small helpers for loading and sanity-checking uploaded traffic CSVs."""

from __future__ import annotations

import pandas as pd


def load_traffic_csv(file) -> pd.DataFrame:
    """
    Load a traffic CSV from a path or file-like object.
    Attempts to parse a 'timestamp' column if present.
    """
    df = pd.read_csv(file)

    for candidate in ("timestamp", "ts", "time", "date"):
        if candidate in df.columns:
            try:
                df[candidate] = pd.to_datetime(df[candidate])
                if candidate != "timestamp":
                    df = df.rename(columns={candidate: "timestamp"})
            except (ValueError, TypeError):
                pass
            break

    return df


def validate_dataframe(df: pd.DataFrame) -> list[str]:
    """Return a list of human-readable warnings about the dataset, if any."""
    warnings: list[str] = []

    if df.empty:
        warnings.append("The uploaded file has no rows.")
        return warnings

    if len(df.columns) < 2:
        warnings.append("Dataset has very few columns — detection quality may be poor.")

    numeric_cols = df.select_dtypes(include="number").columns
    if len(numeric_cols) == 0:
        warnings.append(
            "No numeric columns detected. Isolation Forest works best with "
            "at least a few numeric features (bytes, duration, packet counts, etc.)."
        )

    if len(df) < 50:
        warnings.append(
            "Dataset is quite small (<50 rows) — anomaly scores may be unstable."
        )

    return warnings
