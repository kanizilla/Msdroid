import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import networkx as nx
import matplotlib.pyplot as plt

from apk_analysis.extract_api import extract_api_from_apk
from apk_analysis.apk_to_graph import apk_to_graph


# ---------------- Streamlit UI ----------------

st.set_page_config(
    page_title="MsDroid – Intermediate Analysis",
    layout="centered"
)

st.title("MsDroid – Intermediate APK Analysis")
st.write("Shows API behaviour, call graph, and sensitive API analysis")

uploaded_apk = st.file_uploader("Upload APK file", type=["apk"])


# ---------------- Sensitive API Mapping ----------------

SENSITIVE_API_MAP = {
    "SMS APIs": ["sendTextMessage", "sendMultipartTextMessage"],
    "Contacts APIs": ["readContacts", "getContacts"],
    "Location APIs": ["getLastKnownLocation", "requestLocationUpdates"],
    "Device Info APIs": ["getDeviceId", "getSubscriberId"],
    "Network APIs": ["openConnection", "getNetworkInfo"]
}


# ---------------- Processing ----------------

if uploaded_apk is not None:

    apk_path = "temp.apk"
    with open(apk_path, "wb") as f:
        f.write(uploaded_apk.read())

    if st.button("Run Intermediate Analysis"):

        with st.spinner("Running intermediate analysis..."):

            # 1️⃣ API Extraction
            api_list, call_graph = extract_api_from_apk(apk_path)

            if len(api_list) == 0:
                st.error("No APIs extracted from APK")

            else:
                # 2️⃣ Call Graph Creation
                G = apk_to_graph(api_list, call_graph)

                # ---------------- API Statistics ----------------
                st.subheader("📊 API Statistics")
                st.write(f"Total APIs extracted: {len(api_list)}")
                st.write(f"Total Graph Nodes: {G.number_of_nodes()}")
                st.write(f"Total Graph Edges: {G.number_of_edges()}")

                # ---------------- Sensitive & Sink Counts ----------------
                sensitive_nodes = [
                    n for n, a in G.nodes(data=True)
                    if a.get("is_sensitive", 0) == 1
                ]

                sink_nodes = [
                    n for n, a in G.nodes(data=True)
                    if a.get("is_sink", 0) == 1
                ]

                st.write(f"Sensitive APIs count: {len(sensitive_nodes)}")
                st.write(f"Sink APIs count: {len(sink_nodes)}")

                # ---------------- Sensitive API Names ----------------
                st.subheader("🔐 Sensitive APIs Detected (Category-wise)")

                detected = {}
                for category, apis in SENSITIVE_API_MAP.items():
                    matched = [api for api in api_list if api in apis]
                    if matched:
                        detected[category] = matched

                if detected:
                    for cat, apis in detected.items():
                        st.markdown(f"**{cat}:**")
                        for a in apis:
                            st.write("- " + a)
                else:
                    st.write("No known sensitive APIs detected")

                # ---------------- Sensitive → Sink Interaction ----------------
                interaction_count = 0
                for s in sensitive_nodes:
                    for k in sink_nodes:
                        if nx.has_path(G, s, k):
                            interaction_count += 1

                st.subheader("🔁 Sensitive → Sink Interaction")
                st.write(f"Sensitive to Sink paths detected: {interaction_count}")

                # ---------------- Degree Distribution ----------------
                st.subheader("📈 Node Degree Distribution")
                degrees = [d for _, d in G.degree()]

                fig1, ax1 = plt.subplots()
                ax1.bar(range(len(degrees)), degrees)
                ax1.set_xlabel("Node Index")
                ax1.set_ylabel("Degree")
                st.pyplot(fig1)

                # ---------------- Call Graph Visualization ----------------
                st.subheader("🕸️ API Call Graph Visualization")

                fig2, ax2 = plt.subplots(figsize=(6, 6))
                pos = nx.spring_layout(G, seed=42)

                node_colors = []
                for _, a in G.nodes(data=True):
                    if a.get("is_sensitive", 0) == 1:
                        node_colors.append("red")
                    elif a.get("is_sink", 0) == 1:
                        node_colors.append("orange")
                    else:
                        node_colors.append("lightblue")

                nx.draw(
                    G,
                    pos,
                    node_color=node_colors,
                    node_size=200,
                    with_labels=False,
                    ax=ax2
                )

                st.pyplot(fig2)

                # ---------------- API Category Distribution ----------------
                st.subheader("📊 API Category Distribution")

                normal_count = (
                    G.number_of_nodes()
                    - len(sensitive_nodes)
                    - len(sink_nodes)
                )

                categories = ["Sensitive", "Sink", "Normal"]
                values = [
                    len(sensitive_nodes),
                    len(sink_nodes),
                    normal_count
                ]

                fig3, ax3 = plt.subplots()
                ax3.bar(categories, values)
                ax3.set_ylabel("API Count")
                ax3.set_title("API Category Distribution")
                st.pyplot(fig3)

                # ---------------- Risk Score ----------------
                st.subheader("⚠️ Risk Score (Intermediate Only)")
                risk_score = min(
                    100,
                    (len(sensitive_nodes) * 20 + interaction_count * 10)
                )
                st.progress(risk_score / 100)
                st.write(f"Estimated Risk Score: {risk_score}%")

        if os.path.exists(apk_path):
            os.remove(apk_path)
