# import angr
# import networkx as nx
# from sklearn.metrics.pairwise import cosine_similarity
# import numpy as np

# def extract_cfg_metrics(binary_path):
#     project = angr.Project(binary_path, auto_load_libs=False)
#     cfg = project.analyses.CFGFast(normalize=True)

#     func_metrics = {}

#     for func in cfg.kb.functions.values():
#         graph = func.graph
#         num_blocks = graph.number_of_nodes()
#         num_edges = graph.number_of_edges()
#         avg_degree = sum(dict(graph.degree()).values()) / num_blocks if num_blocks > 0 else 0
#         cc = num_edges - num_blocks + 2  
#         density = (2 * num_edges) / (num_blocks * (num_blocks - 1)) if num_blocks > 1 else 0

#         func_metrics[func.name] = {
#             "blocks": num_blocks,
#             "edges": num_edges,
#             "avg_degree": round(avg_degree, 2),
#             "cyclomatic_complexity": cc,
#             "density": round(density, 4),
#         }

#     return func_metrics

# def compare_cfg_vectors(metrics1, metrics2):
#     if not metrics1 or not metrics2:
#         return 0.0

#     vecs1 = [np.array(list(m.values())) for m in metrics1.values()]
#     vecs2 = [np.array(list(m.values())) for m in metrics2.values()]

#     sims = []

#     for v1 in vecs1:
#         v1 = v1.reshape(1, -1)
#         best_sim = 0.0
#         for v2 in vecs2:
#             v2 = v2.reshape(1, -1)
#             sim = cosine_similarity(v1, v2)[0][0]
#             best_sim = max(best_sim, sim)
#         sims.append(best_sim)

#     return round(np.mean(sims), 4) if sims else 0.0

import angr
import numpy as np
from sklearn.metrics.pairwise import cosine_similarity
from scipy.spatial.distance import euclidean

def extract_cfg_metrics(binary_path):
    """Extract normalized CFG features per function"""
    project = angr.Project(binary_path, auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True)
    
    features = {}
    for func in cfg.kb.functions.values():
        graph = func.graph
        num_blocks = graph.number_of_nodes()
        num_edges = graph.number_of_edges()
        
        # Calculate normalized features
        if num_blocks > 0:
            avg_degree = sum(dict(graph.degree()).values()) / num_blocks
            complexity = num_edges - num_blocks + 2  
            density = (2 * num_edges) / (num_blocks * (num_blocks - 1)) if num_blocks > 1 else 0
            norm_complexity = complexity / num_blocks
        else:
            avg_degree = complexity = density = norm_complexity = 0
        
        features[func.name] = np.array([
            avg_degree,
            density,
            norm_complexity
        ])
    
    return features

def compare_cfg_vectors(features1, features2):
    """Compare CFGs using matched functions and structural similarity"""
    # Get common functions
    common_funcs = set(features1.keys()) & set(features2.keys())
    
    if not common_funcs:
        return 0.0, 0.0, 0.0
    
    # 1. Feature similarity (for common functions)
    feature_diffs = []
    for func in common_funcs:
        # Euclidean distance between normalized feature vectors
        diff = euclidean(features1[func], features2[func])
        feature_diffs.append(diff)
    
    avg_feature_sim = 1 - (np.mean(feature_diffs) / np.sqrt(3))  # Normalize
    
    # 2. Size similarity (compare function counts)
    size_sim = min(len(features1), len(features2)) / max(len(features1), len(features2))
    
    # 3. Coverage similarity (common function ratio)
    coverage_sim = len(common_funcs) / min(len(features1), len(features2))
    
    # Combined similarity (weighted average)
    return 0.5 * avg_feature_sim + 0.3 * coverage_sim + 0.2 * size_sim