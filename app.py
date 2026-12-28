"""Compact Streamlit interface for the Banking Mini-SOC analyst workspace."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from src.dashboard_data import (
    DEFAULT_DATABASE_PATH,
    load_alert_evidence,
    load_alerts,
    load_authentication_events,
)

st.set_page_config(
    page_title="Banking SOC | Analyst Workspace",
    page_icon="SOC",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
        :root { color-scheme: light; }
        .stApp { background: #f5f7fa; color: #17283d; }
        [data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"] { display: none !important; }
        [data-testid="stSidebar"], [data-testid="collapsedControl"] { display: none; }
        [data-testid="stMainBlockContainer"] { padding: .3rem 1rem 1rem; max-width: 100%; }
        h1, h2, h3 { color: #17304c; letter-spacing: -.015em; }
        h1 { font-size: 1.12rem !important; margin: .05rem 0 .1rem; }
        h2 { font-size: 1rem !important; margin: .4rem 0 .25rem !important; }
        h3 { font-size: .92rem !important; }
        p, li { font-size: .86rem; }
        [data-testid="stDataFrame"] { border: 1px solid #d8e0e9; border-radius: 5px; }
        div.stButton > button, div.stDownloadButton > button {
            min-height: 1.85rem; padding: .15rem .62rem; border-radius: 4px; font-weight: 600;
        }
        .st-key-auth_previous button, .st-key-auth_next button,
        .st-key-alerts_previous button, .st-key-alerts_next button {
            min-width: 2.35rem; width: 2.35rem; padding: 0;
        }
        [data-testid="stVerticalBlock"] { gap: .38rem; }
        .st-key-soc_topbar { background: #112a43; border: 1px solid #203a55; border-radius: 7px; padding: .38rem .75rem; margin-bottom: .6rem; }
        .st-key-soc_topbar [data-testid="stHorizontalBlock"] { align-items: center; }
        .st-key-soc_topbar .soc-brand { color: #f6f8fb; font-size: 1.08rem; font-weight: 750; letter-spacing: .035em; padding-top: .18rem; white-space: nowrap; }
        .st-key-soc_topbar .soc-status { color: #b8c8d8; font-size: .69rem; text-align: right; padding-top: .3rem; white-space: nowrap; }
        .st-key-soc_topbar div.stButton > button { border: 1px solid transparent; background: transparent; color: #e8eef5; white-space: nowrap; }
        .st-key-soc_topbar div.stButton > button:hover { background: #263f59; border-color: #46617d; color: #fff; }
        .st-key-soc_topbar div.stButton > button[kind="primary"] { background: #36536f; border-color: #58738d; color: #fff; }
        .filter-panel { background:#fff; border:1px solid #d8e0e9; border-radius:6px; padding:.38rem .5rem .12rem; }
        .toolbar-count { color:#42556b; font-size:.8rem; font-weight:650; padding:.35rem 0; white-space:nowrap; }
        .toolbar-page { color:#42556b; font-size:.78rem; text-align:center; padding:.36rem 0; white-space:nowrap; }
        .severity-high { color: #ad2f3a; font-weight: 700; }
        .severity-medium { color: #956000; font-weight: 700; }
        .severity-low { color: #16704a; font-weight: 700; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(show_spinner="Loading authentication records…", ttl=60)
def cached_events(database_path: str) -> pd.DataFrame:
    return load_authentication_events(Path(database_path))


@st.cache_data(show_spinner="Loading alert evidence…", ttl=60)
def cached_alert_evidence(database_path: str) -> pd.DataFrame:
    return load_alert_evidence(Path(database_path))


@st.cache_data(show_spinner="Loading alert records…", ttl=60)
def cached_alerts(database_path: str) -> pd.DataFrame:
    return load_alerts(Path(database_path))


AUTH_DISPLAY_NAMES = {
    "event_id": "Event ID",
    "timestamp": "Timestamp",
    "source_ip": "Source IP",
    "username": "Account",
    "event_type": "Result",
    "country": "Country",
    "device_type": "Device",
}
ALERT_DISPLAY_NAMES = {
    "alert_id": "Alert ID",
    "timestamp": "Timestamp",
    "source_ip": "Source IP",
    "username": "Account",
    "detection_rule_id": "Rule",
    "detection_rule_name": "Detection",
    "related_event_count": "Related events",
    "severity": "Severity",
    "status": "Status",
}
EVIDENCE_DISPLAY_NAMES = {
    "event_id": "Event ID",
    "timestamp": "Timestamp",
    "source_ip": "Source IP",
    "username": "Account",
    "event_type": "Result",
    "country": "Country",
    "device_type": "Device",
    "is_attack_ip": "Dataset attack-IP label",
    "is_account_takeover": "Dataset takeover label",
}


def _display_columns(frame: pd.DataFrame, names: dict[str, str]) -> pd.DataFrame:
    return frame.rename(columns=names)


def _date_filter(frame: pd.DataFrame, column: str, key: str) -> pd.DataFrame:
    """Render an inclusive date range and apply it to an ISO timestamp column."""
    timestamps = pd.to_datetime(frame[column], errors="coerce")
    if timestamps.empty or timestamps.isna().all():
        return frame
    minimum = timestamps.min().date()
    maximum = timestamps.max().date()
    selected = st.date_input(
        "Date range",
        value=(minimum, maximum),
        min_value=minimum,
        max_value=maximum,
        key=key,
        label_visibility="collapsed",
        format="YYYY-MM-DD",
    )
    if isinstance(selected, tuple) and len(selected) == 2:
        start_date, end_date = selected
        return frame.loc[
            timestamps.dt.date.between(start_date, end_date)
        ].copy()
    return frame


def _text_filter(frame: pd.DataFrame, column: str, label: str, key: str) -> pd.DataFrame:
    value = st.text_input(label, placeholder=label, label_visibility="collapsed", key=key).strip()
    if value:
        return frame.loc[frame[column].astype(str).str.contains(value, case=False, regex=False)].copy()
    return frame


def _paginate(
    frame: pd.DataFrame,
    *,
    key: str,
    page_size: int = 40,
    download_frame: pd.DataFrame,
    download_name: str,
    evidence_download: pd.DataFrame | None = None,
) -> None:
    total = len(frame)
    if total == 0:
        st.info("No records match the selected filters.")
        return
    pages = max(1, (total + page_size - 1) // page_size)
    page_key = f"{key}_page"
    current_page = min(max(1, int(st.session_state.get(page_key, 1))), pages)
    st.session_state[page_key] = current_page
    toolbar = st.columns([2.5, .45, .7, .45, 1.3, 1.35], gap="small", vertical_alignment="center")
    with toolbar[0]:
        st.markdown(f'<div class="toolbar-count">{total:,} matching records</div>', unsafe_allow_html=True)
    with toolbar[1]:
        if st.button("‹", key=f"{key}_previous", disabled=current_page <= 1, use_container_width=True):
            st.session_state[page_key] = current_page - 1
            st.rerun()
    with toolbar[2]:
        st.markdown(f'<div class="toolbar-page">{current_page:,} / {pages:,}</div>', unsafe_allow_html=True)
    with toolbar[3]:
        if st.button("›", key=f"{key}_next", disabled=current_page >= pages, use_container_width=True):
            st.session_state[page_key] = current_page + 1
            st.rerun()
    with toolbar[5]:
        if evidence_download is not None:
            _download_csv("Evidence CSV", evidence_download, "alert_evidence_filtered.csv", f"{key}_evidence_download")
        else:
            _download_csv("Download CSV", download_frame, download_name, f"{key}_download")
    if evidence_download is not None:
        with toolbar[4]:
            _download_csv("Alerts CSV", download_frame, download_name, f"{key}_download")
    first_index = (int(current_page) - 1) * page_size
    page = frame.iloc[first_index : first_index + page_size]
    _severity_table(page, hide_index=True, width="stretch", height=650)


def _download_csv(label: str, frame: pd.DataFrame, filename: str, key: str) -> None:
    st.download_button(
        label,
        data=frame.to_csv(index=False).encode("utf-8-sig"),
        file_name=filename,
        mime="text/csv",
        key=key,
    )


def _severity_style(value: object) -> str:
    styles = {
        "LOW": "background-color: #e8f5ee; color: #176c48; font-weight: 700",
        "MEDIUM": "background-color: #fff3d6; color: #8a5400; font-weight: 700",
        "HIGH": "background-color: #fde8e8; color: #a62d35; font-weight: 700",
    }
    return styles.get(str(value).upper(), "")


def _severity_table(frame: pd.DataFrame, **kwargs: object) -> None:
    """Render a table with compact severity status colors where present."""
    severity_column = next((name for name in ("severity", "Severity") if name in frame.columns), None)
    if severity_column:
        st.dataframe(frame.style.map(_severity_style, subset=[severity_column]), **kwargs)
    else:
        st.dataframe(frame, **kwargs)


def _authentication_page(events: pd.DataFrame) -> None:
    filtered = events
    with st.container(key="auth_filters"):
        search, date_range, ip_filter, user_filter, result_filter, country_filter, device_filter = st.columns(
            [1.65, 1.55, 1.25, 1.25, 1.05, 1.0, 1.0], gap="small", vertical_alignment="center"
        )
        with search:
            search_value = st.text_input(
                "Search", placeholder="Search logs", label_visibility="collapsed", key="auth_search"
            ).strip()
        with date_range:
            filtered = _date_filter(filtered, "timestamp", "auth_dates")
        with ip_filter:
            filtered = _text_filter(filtered, "source_ip", "Source IP", "auth_ip")
        with user_filter:
            filtered = _text_filter(filtered, "username", "Account", "auth_user")
        with result_filter:
            result = st.selectbox(
                "Result", ["All results", "Success", "Failed"], key="auth_result",
                label_visibility="collapsed",
            )
        with country_filter:
            countries = sorted(events["country"].dropna().astype(str).unique())
            selected_countries = st.multiselect(
                "Country", countries, placeholder="Country", key="auth_country", label_visibility="collapsed"
            )
        with device_filter:
            devices = sorted(events["device_type"].dropna().astype(str).unique())
            selected_devices = st.multiselect(
                "Device", devices, placeholder="Device", key="auth_device", label_visibility="collapsed"
            )
    if search_value:
        searchable = filtered.astype("string").fillna("").agg(" ".join, axis=1).str.contains(
            search_value, case=False, regex=False
        )
        filtered = filtered.loc[searchable].copy()
    result_values = {"Success": "SUCCESS_LOGIN", "Failed": "FAILED_LOGIN"}
    if result in result_values:
        filtered = filtered.loc[filtered["event_type"] == result_values[result]].copy()
    if selected_countries:
        filtered = filtered.loc[filtered["country"].isin(selected_countries)].copy()
    if selected_devices:
        filtered = filtered.loc[filtered["device_type"].isin(selected_devices)].copy()
    result_labels = {"SUCCESS_LOGIN": "Success", "FAILED_LOGIN": "Failed"}
    export_frame = filtered.copy()
    export_frame["event_type"] = export_frame["event_type"].map(result_labels).fillna(export_frame["event_type"])
    export_frame = _display_columns(export_frame, AUTH_DISPLAY_NAMES)
    _paginate(
        export_frame,
        key="auth",
        download_frame=export_frame,
        download_name="authentication_events_filtered.csv",
    )


def _alerts_page(alerts: pd.DataFrame, evidence: pd.DataFrame) -> None:
    filtered = alerts
    with st.container(key="alert_filters"):
        first = st.columns([1, 1.1, 1.1, 1.1, 1.5], gap="small", vertical_alignment="center")
        with first[0]:
            severity_options = sorted(alerts["severity"].dropna().unique().tolist())
            chosen_severity = st.multiselect("Severity", severity_options, placeholder="Severity", key="alert_severity", label_visibility="collapsed")
        with first[1]:
            rule_options = sorted(alerts["detection_rule_id"].dropna().unique().tolist())
            chosen_rules = st.multiselect("Rule", rule_options, placeholder="Detection rule", key="alert_rule", label_visibility="collapsed")
        with first[2]:
            filtered = _text_filter(alerts, "source_ip", "Source IP contains", "alert_ip")
        with first[3]:
            filtered = _text_filter(filtered, "username", "Account", "alert_user")
        with first[4]:
            filtered = _date_filter(filtered, "timestamp", "alert_dates")
    if chosen_severity:
        filtered = filtered.loc[filtered["severity"].isin(chosen_severity)].copy()
    if chosen_rules:
        filtered = filtered.loc[filtered["detection_rule_id"].isin(chosen_rules)].copy()

    display_alerts = _display_columns(filtered, ALERT_DISPLAY_NAMES)
    filtered_evidence = evidence.loc[evidence["alert_id"].isin(filtered["alert_id"])].copy()
    display_evidence = _display_columns(
        filtered_evidence, {"alert_id": "Alert ID", **EVIDENCE_DISPLAY_NAMES}
    )
    _paginate(
        display_alerts,
        key="alerts",
        download_frame=display_alerts,
        download_name="security_alerts_filtered.csv",
        evidence_download=display_evidence,
    )
    if filtered.empty:
        return

    st.subheader("Inspect alert")
    choices = filtered["alert_id"].tolist()
    selected_id = st.selectbox(
        "Alert ID",
        choices,
        format_func=lambda alert_id: (
            f"{alert_id} · {filtered.loc[filtered['alert_id'] == alert_id, 'severity'].iloc[0]} · "
            f"{filtered.loc[filtered['alert_id'] == alert_id, 'detection_rule_id'].iloc[0]}"
        ),
        key="inspect_alert_id",
    )
    selected_alert = filtered.loc[filtered["alert_id"] == selected_id].iloc[0]
    details = st.columns(5)
    for col, label, value in zip(
        details,
        ("Rule", "Severity", "Timestamp", "Source IP", "Account"),
        (
            f"{selected_alert['detection_rule_id']} · {selected_alert['detection_rule_name']}",
            selected_alert["severity"],
            selected_alert["timestamp"],
            selected_alert["source_ip"],
            selected_alert["username"],
        ),
    ):
        col.write(f"**{label}**")
        col.write(str(value))
    linked = evidence.loc[evidence["alert_id"] == selected_id].copy()
    st.caption(f"Supporting authentication events: {len(linked):,}")
    linked["event_type"] = linked["event_type"].map(
        {"SUCCESS_LOGIN": "Success", "FAILED_LOGIN": "Failed"}
    ).fillna(linked["event_type"])
    st.dataframe(
        _display_columns(linked.drop(columns="alert_id"), EVIDENCE_DISPLAY_NAMES),
        hide_index=True,
        width="stretch",
        height=300,
    )


def main() -> None:
    if "soc_page" not in st.session_state:
        st.session_state.soc_page = "Authentication Logs"

    with st.container(key="soc_topbar"):
        brand, spacer, auth_nav, alerts_nav, status = st.columns(
            [2.2, 3.5, 1.6, 1.35, 1.65], gap="small", vertical_alignment="center"
        )
        with brand:
            st.markdown('<div class="soc-brand">BANKING SOC</div>', unsafe_allow_html=True)
        with auth_nav:
            if st.button(
                "Authentication Logs",
                type="primary" if st.session_state.soc_page == "Authentication Logs" else "secondary",
                use_container_width=True,
                key="nav_auth",
            ):
                st.session_state.soc_page = "Authentication Logs"
                st.rerun()
        with alerts_nav:
            if st.button(
                "Security Alerts",
                type="primary" if st.session_state.soc_page == "Security Alerts" else "secondary",
                use_container_width=True,
                key="nav_alerts",
            ):
                st.session_state.soc_page = "Security Alerts"
                st.rerun()
        with status:
            st.markdown('<div class="soc-status">OFFLINE · HISTORICAL</div>', unsafe_allow_html=True)

    database_path = str(DEFAULT_DATABASE_PATH.resolve())
    if st.session_state.soc_page == "Authentication Logs":
        _authentication_page(cached_events(database_path))
    else:
        _alerts_page(cached_alerts(database_path), cached_alert_evidence(database_path))


if __name__ == "__main__":
    main()
