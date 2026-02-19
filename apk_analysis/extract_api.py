from androguard.misc import AnalyzeAPK
import networkx as nx


def extract_api_from_apk(apk_path):
    """
    Extract API calls and build call graph using Androguard
    (compatible with newer versions)
    """
    print(f"[*] Analyzing APK: {apk_path}")

    a, d, dx = AnalyzeAPK(apk_path)

    api_calls = set()
    call_graph = nx.DiGraph()

    for method in dx.get_methods():
        # SOURCE method
        src_class = method.method.class_name
        src_name = method.method.name
        src = f"{src_class}->{src_name}"

        for _, call, _ in method.get_xref_to():
            # DESTINATION method
            dst_class = call.class_name
            dst_name = call.name
            dst = f"{dst_class}->{dst_name}"

            call_graph.add_edge(src, dst)
            api_calls.add(dst)

    print(f"[*] Total APIs extracted: {len(api_calls)}")
    print(f"[*] Call graph nodes : {call_graph.number_of_nodes()}")
    print(f"[*] Call graph edges : {call_graph.number_of_edges()}")

    # Save call graph (for report / visualization)
    nx.write_gml(call_graph, "call_graph.gml")

    return list(api_calls), call_graph

