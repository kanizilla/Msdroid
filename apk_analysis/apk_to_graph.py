import networkx as nx
from preprocessing.api_mapping import is_sensitive, is_sink


def apk_to_graph(api_list, call_graph=None, max_nodes=2000):
    """
    Build graph from API list using call graph edges
    to avoid memory explosion.
    """

    G = nx.Graph()

    # LIMIT number of APIs (VERY IMPORTANT)
    api_list = api_list[:max_nodes]

    # Add nodes with features
    for api in api_list:
        G.add_node(
            api,
            is_sensitive=int(is_sensitive(api)),
            is_sink=int(is_sink(api))
        )

    # Add edges ONLY if call graph exists
    if call_graph is not None:
        for u, v in call_graph.edges():
            if u in G.nodes and v in G.nodes:
                G.add_edge(u, v)

    return G
