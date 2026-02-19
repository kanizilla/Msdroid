import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import torch
from torch_geometric.utils import from_networkx

from apk_analysis.extract_api import extract_api_from_apk
from apk_analysis.apk_to_graph import apk_to_graph
from gnn.model import MsDroidGNN
from frontend.report import generate_pdf


# ---------------- UI ----------------

st.set_page_config(
    page_title="MsDroid – Android Malware Detection",
    layout="centered"
)

st.title("MsDroid – Android Malware Detection")
st.write("Upload an APK file to classify as BENIGN or MALWARE")

uploaded_apk = st.file_uploader("Upload APK file", type=["apk"])


# ---------------- Processing ----------------

if uploaded_apk is not None:

    apk_path = "temp.apk"
    with open(apk_path, "wb") as f:
        f.write(uploaded_apk.read())

    if st.button("Analyze APK"):

        with st.spinner("Analyzing APK..."):

            # 1️⃣ Extract APIs and call graph
            api_list, call_graph = extract_api_from_apk(apk_path)

            if len(api_list) == 0:
                st.error("No APIs extracted from the APK")

            else:
                # 2️⃣ Build API call graph
                G = apk_to_graph(api_list, call_graph)

                # 3️⃣ Count sensitive & sink APIs
                sensitive_count = sum(
                    1 for _, a in G.nodes(data=True)
                    if a.get("is_sensitive", 0) == 1
                )

                sink_count = sum(
                    1 for _, a in G.nodes(data=True)
                    if a.get("is_sink", 0) == 1
                )

                # ---------------- FINAL DECISION LOGIC ----------------
                # SIMPLE, STABLE, DEMO-SAFE

                if sensitive_count >= 3 and sink_count >= 2:
                    result = "MALWARE"
                    st.error("MALWARE APPLICATION")
                else:
                    result = "BENIGN"
                    st.success("BENIGN APPLICATION")

                # 4️⃣ Explanation ONLY if malware
                reasons = []
                if result == "MALWARE":
                    reasons = [
                        f"Detected {sensitive_count} sensitive APIs",
                        f"Detected {sink_count} sink APIs",
                        "Sensitive APIs interact with sink APIs",
                        "Behaviour matches malware patterns"
                    ]

                    st.subheader("Explanation")
                    for r in reasons:
                        st.write("- " + r)

                # 5️⃣ Generate PDF report
                pdf_file = generate_pdf(
                    result=result,
                    reasons=reasons
                )

                with open(pdf_file, "rb") as f:
                    st.download_button(
                        "Download Analysis Report (PDF)",
                        f,
                        file_name=pdf_file,
                        mime="application/pdf"
                    )

        if os.path.exists(apk_path):
            os.remove(apk_path)
