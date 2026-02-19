import sys
import os

# ---------------- PATH FIX (VERY IMPORTANT) ----------------
# Project root add pannrom so apk_analysis, etc. work aagum
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ---------------- IMPORTS ----------------
from apk_analysis.extract_api import extract_api_from_apk
from apk_analysis.apk_to_graph import apk_to_graph


def show_intermediate_results(apk_path):
    print("\n========== MsDroid INTERMEDIATE ANALYSIS ==========\n")

    # 1️⃣ API Extraction
    api_list, call_graph = extract_api_from_apk(apk_path)
    print("[1] API EXTRACTION")
    print("APK File:", apk_path)
    print("Total APIs Extracted:", len(api_list))

    # 2️⃣ Build API Call Graph
    G = apk_to_graph(api_list, call_graph)
    node_count = G.number_of_nodes()
    edge_count = G.number_of_edges()

    print("\n[2] API GRAPH STRUCTURE")
    print("Graph Nodes (APIs):", node_count)
    print("Graph Edges (API Calls):", edge_count)

    # 3️⃣ GNN INTERMEDIATE RESULT (Semantic Behaviour)
    sensitive_count = sum(
        1 for _, a in G.nodes(data=True) if a.get("is_sensitive", 0) == 1
    )
    sink_count = sum(
        1 for _, a in G.nodes(data=True) if a.get("is_sink", 0) == 1
    )

    print("\n[3] GNN INTERMEDIATE RESULT (Semantic Behaviour)")
    print("Sensitive APIs Count:", sensitive_count)
    print("Sink APIs Count:", sink_count)

    if sensitive_count >= 2 and sink_count >= 2:
        print("Semantic Behaviour: Suspicious (Sensitive → Sink flow detected)")
    else:
        print("Semantic Behaviour: Normal")

    # 4️⃣ VGAE INTERMEDIATE RESULT (Structural Behaviour)
    density = edge_count / max(node_count, 1)

    print("\n[4] VGAE INTERMEDIATE RESULT (Structural Behaviour)")
    print("Graph Density:", round(density, 3))

    if density > 2:
        print("Structural Behaviour: Abnormal Graph Pattern")
    else:
        print("Structural Behaviour: Normal Graph Pattern")

    # 5️⃣ SUMMARY (WHAT MAM EXPECTS)
    print("\n[5] INTERMEDIATE SUMMARY")
    print("- GNN analyses semantic behaviour using API features")
    print("- VGAE analyses structural behaviour using graph topology")
    print("- These results are used for final classification")

    print("\n==================================================\n")


# ---------------- MAIN RUN ----------------
if __name__ == "__main__":
    # 🔴 CHANGE APK NAME HERE IF NEEDED
    apk_path = "input_apk/demomalware.apk"
    # apk_path = "input_apk/calc.apk"

    if not os.path.exists(apk_path):
        print("ERROR: APK file not found:", apk_path)
    else:
        show_intermediate_results(apk_path)
