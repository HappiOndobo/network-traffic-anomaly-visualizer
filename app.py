"""
Network Traffic Anomaly Visualizer
-----------------------------------
Interactive dashboard that scores uploaded network traffic for anomalies
using Isolation Forest, with a risk-level breakdown inspired by the
RBSF (Risk-Based Security Framework) project.

Run with:  streamlit run app.py
"""

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent / "src"))
from detector import TrafficAnomalyDetector  # noqa: E402
from utils import load_traffic_csv, validate_dataframe  # noqa: E402

# ─────────────────────────────────────────────────────────────
# Page config & light styling
# ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Traffic Anomaly Visualizer",
    page_icon="🛰️",
    layout="wide",
)

RISK_COLORS = {
    "Low": "#2E7D32",
    "Medium": "#F9A825",
    "High": "#EF6C00",
    "Critical": "#C62828",
}

st.markdown(
    """
    <style>
    .block-container {padding-top: 2rem;}
    div[data-testid="stMetricValue"] {font-size: 1.8rem;}
    </style>
    """,
    unsafe_allow_html=True,
)

# ─────────────────────────────────────────────────────────────
# Sidebar — data input & model settings
# ─────────────────────────────────────────────────────────────
st.sidebar.title("🛰️ Traffic Anomaly Visualizer")
st.sidebar.caption("Unsupervised network anomaly detection with Isolation Forest")

st.sidebar.markdown("### 1. Data")
data_source = st.sidebar.radio(
    "Choose a data source",
    ["Use sample dataset", "Upload my own CSV"],
    label_visibility="collapsed",
)

uploaded_df = None
if data_source == "Upload my own CSV":
    uploaded_file = st.sidebar.file_uploader("Upload network traffic CSV", type=["csv"])
    if uploaded_file is not None:
        uploaded_df = load_traffic_csv(uploaded_file)
else:
    sample_path = Path(__file__).parent / "data" / "sample_traffic.csv"
    uploaded_df = load_traffic_csv(sample_path)
    st.sidebar.info("Using bundled synthetic sample (1,000 records, ~5% anomalies).")

st.sidebar.markdown("### 2. Model sensitivity")
contamination = st.sidebar.slider(
    "Expected anomaly rate",
    min_value=0.01, max_value=0.20, value=0.05, step=0.01,
    help="Isolation Forest's 'contamination' parameter — your estimate of "
         "what fraction of traffic is anomalous. Higher = more records flagged.",
)

st.sidebar.markdown("---")
st.sidebar.caption(
    "Built as a portfolio companion to the RBSF (Risk-Based Security Framework) "
    "master's thesis project."
)

# ─────────────────────────────────────────────────────────────
# Main panel
# ─────────────────────────────────────────────────────────────
st.title("Network Traffic Anomaly Visualizer")
st.caption(
    "Upload any network flow CSV — the app scores each record with an "
    "unsupervised Isolation Forest model and assigns a 0–1 risk score, "
    "with no labeled attack data required."
)

if uploaded_df is None:
    st.info("👈 Upload a CSV or select the sample dataset from the sidebar to begin.")
    st.markdown(
        """
        **Expected format:** any tabular network flow data works. Common useful columns:

        - `timestamp` — when the connection occurred
        - `src_ip`, `dst_ip` — endpoints (excluded from scoring, kept for context)
        - `protocol`, `service` — categorical flow metadata
        - `duration`, `src_bytes`, `dst_bytes`, `src_pkts`, `dst_pkts` — numeric flow stats

        The app auto-detects numeric vs. categorical columns — it doesn't require
        an exact schema.
        """
    )
    st.stop()

warnings = validate_dataframe(uploaded_df)
for w in warnings:
    st.warning(w)

if uploaded_df.empty or len(uploaded_df.select_dtypes(include="number").columns) == 0:
    st.error("Cannot proceed — dataset has no usable numeric features.")
    st.stop()

# ── Run detection ──────────────────────────────────────────
with st.spinner("Scoring traffic with Isolation Forest..."):
    detector = TrafficAnomalyDetector(contamination=contamination)
    scored = detector.fit_predict(uploaded_df)
    summary = detector.summary(scored)

# ── Summary metrics ────────────────────────────────────────
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total records", f"{summary['total_records']:,}")
c2.metric("Flagged anomalies", f"{summary['anomalies_flagged']:,}")
c3.metric("Anomaly rate", f"{summary['anomaly_rate_pct']}%")
c4.metric("Critical risk", f"{summary['risk_level_counts'].get('Critical', 0):,}")

st.markdown("---")

# ── Charts row ──────────────────────────────────────────────
left, right = st.columns([3, 2])

with left:
    st.subheader("Anomaly score distribution")
    fig_hist = px.histogram(
        scored, x="anomaly_score", color="risk_level",
        color_discrete_map=RISK_COLORS,
        nbins=40,
        category_orders={"risk_level": ["Low", "Medium", "High", "Critical"]},
    )
    fig_hist.update_layout(
        xaxis_title="Anomaly score (0 = normal, 1 = most anomalous)",
        yaxis_title="Number of records",
        bargap=0.02,
        legend_title="Risk level",
        height=380,
        margin=dict(t=10, b=10, l=10, r=10),
    )
    st.plotly_chart(fig_hist, use_container_width=True)

with right:
    st.subheader("Risk level breakdown")
    counts = summary["risk_level_counts"]
    fig_pie = go.Figure(
        data=[go.Pie(
            labels=list(counts.keys()),
            values=list(counts.values()),
            marker=dict(colors=[RISK_COLORS[k] for k in counts.keys()]),
            hole=0.45,
        )]
    )
    fig_pie.update_layout(height=380, margin=dict(t=10, b=10, l=10, r=10))
    st.plotly_chart(fig_pie, use_container_width=True)

# ── Timeline (if timestamp available) ──────────────────────
if "timestamp" in scored.columns:
    st.subheader("Traffic timeline")
    fig_time = px.scatter(
        scored, x="timestamp", y="anomaly_score", color="risk_level",
        color_discrete_map=RISK_COLORS,
        category_orders={"risk_level": ["Low", "Medium", "High", "Critical"]},
        hover_data=[c for c in ["src_ip", "dst_ip", "protocol"] if c in scored.columns],
    )
    fig_time.update_layout(
        height=350,
        xaxis_title="Time",
        yaxis_title="Anomaly score",
        legend_title="Risk level",
        margin=dict(t=10, b=10, l=10, r=10),
    )
    st.plotly_chart(fig_time, use_container_width=True)

st.markdown("---")

# ── Flagged records table ──────────────────────────────────
st.subheader("Flagged records")

risk_filter = st.multiselect(
    "Filter by risk level",
    options=["Low", "Medium", "High", "Critical"],
    default=["High", "Critical"],
)

display_df = scored[scored["risk_level"].isin(risk_filter)].sort_values(
    "anomaly_score", ascending=False
)

st.dataframe(
    display_df.style.format({"anomaly_score": "{:.3f}"}),
    use_container_width=True,
    height=350,
)

st.download_button(
    "⬇️ Download scored results as CSV",
    data=scored.sort_values("anomaly_score", ascending=False).to_csv(index=False),
    file_name="scored_traffic.csv",
    mime="text/csv",
)

st.caption(
    f"Showing {len(display_df):,} of {len(scored):,} records matching the selected risk levels."
)
