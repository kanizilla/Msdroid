import torch
import torch.nn.functional as F
from torch_geometric.nn import GCNConv, global_mean_pool


class MsDroidGNN(torch.nn.Module):
    def __init__(self, input_dim=2, hidden_dim=64, num_classes=2):
        super(MsDroidGNN, self).__init__()

        self.conv1 = GCNConv(input_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, hidden_dim)

        self.classifier = torch.nn.Linear(hidden_dim, num_classes)

    def forward(self, data):
        x, edge_index, batch = data.x, data.edge_index, data.batch

        x = self.conv1(x, edge_index)
        x = F.relu(x)

        x = self.conv2(x, edge_index)
        x = F.relu(x)

        x = global_mean_pool(x, batch)
        out = self.classifier(x)

        return out
