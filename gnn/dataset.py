import pickle
import torch
from torch_geometric.utils import from_networkx


class MsDroidDataset:
    def __init__(self, graph_path):
        with open(graph_path, "rb") as f:
            self.graphs, self.labels = pickle.load(f)

        self.data_list = []
        self._process()

    def _process(self):
        print("[*] Converting graphs to PyTorch Geometric format...")

        for gid, G in self.graphs.items():
            data = from_networkx(G)

            # Node features
            x = []
            for node in G.nodes(data=True):
                is_sensitive = node[1].get("is_sensitive", 0)
                is_sink = node[1].get("is_sink", 0)
                x.append([is_sensitive, is_sink])

            data.x = torch.tensor(x, dtype=torch.float)
            data.y = torch.tensor([self.labels[gid]], dtype=torch.long)

            self.data_list.append(data)

        print(f"[*] Total PyG graphs: {len(self.data_list)}")

    def get(self):
        return self.data_list
