# Binary Similarity Detection Using Instruction + Function Call Graphs

import os
import angr
import numpy as np
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from grakel import Graph, GraphKernel
import argparse
from tqdm import tqdm
import networkx as nx
from lib_similarity import *
from static_strings import *
def extract_all_opcodes(binary_path):
    project = angr.Project(binary_path, auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True)
    opcode_corpus = []
    func_opcode_map = {}

    for func in cfg.kb.functions.values():
        opcodes = []
        try:
            blocks = list(func.blocks)
            for block in blocks:
                for insn in block.capstone.insns:
                    opcodes.append(insn.mnemonic.lower())
        except Exception:
            continue

        if opcodes:
            opcode_str = " ".join(opcodes)
            opcode_corpus.append(opcode_str)
            func_opcode_map[func.name] = opcode_str

    return opcode_corpus, func_opcode_map

def vectorize_functions(func_opcode_map, vectorizer):
    function_features = {}
    for fname, opcode_str in func_opcode_map.items():
        x = vectorizer.transform([opcode_str]).toarray()[0]
        meta_features = np.array([len(opcode_str), len(opcode_str.split())])
        function_features[fname] = np.concatenate((x, meta_features))
    return function_features

def compare_feature_embeddings(feat1, feat2):
    sims = []
    result = {}
    keys1 = list(feat1.keys())
    keys2 = list(feat2.keys())

    if not keys1 or not keys2:
        return result, 0.0

    mat2 = np.vstack([feat2[k] for k in keys2])

    for k1 in keys1:
        v1 = feat1[k1].reshape(1, -1)
        sim_scores = cosine_similarity(v1, mat2)[0]
        best_idx = np.argmax(sim_scores)
        best_sim = sim_scores[best_idx]
        result[k1] = (keys2[best_idx], best_sim)
        sims.append(best_sim)

    matched_ratio = len(sims) / max(len(keys1), 1)
    avg_similarity = np.mean(sims) if sims else 0.0
    adjusted_similarity = avg_similarity * matched_ratio
    return result, adjusted_similarity

def extract_named_call_edges(cfg):
    edges = []
    for src, dst in cfg.functions.callgraph.edges():
        src_name = cfg.functions[src].name if src in cfg.functions else str(src)
        dst_name = cfg.functions[dst].name if dst in cfg.functions else str(dst)
        edges.append((src_name, dst_name))
    return edges

def extract_named_call_graph(binary_path):
    project = angr.Project(binary_path, auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True)
    named_edges = extract_named_call_edges(cfg)
    return named_edges

def print_named_call_chain(edges, label):
    print(f"\n[+] Named Call Graph Chain ({label}):")
    graph = nx.DiGraph()
    graph.add_edges_from(edges)
    if 'main' not in graph:
        print("  [!] 'main' function not found in call graph")
        return
    visited = set()
    def dfs(node, depth):
        if node in visited:
            return
        visited.add(node)
        for neighbor in graph.successors(node):
            print("  " + "  "*depth + f"{node} -> {neighbor}")
            dfs(neighbor, depth+1)
    dfs('main', 0)

def jaccard_similarity(set1, set2):
    intersection = len(set1 & set2)
    union = len(set1 | set2)
    return intersection / union if union > 0 else 0.0

def compare_named_call_graphs(edges1, edges2):
    calls1 = set(edges1)
    calls2 = set(edges2)
    return jaccard_similarity(calls1, calls2)

def write_results(matches, outfile):
    with open(outfile, 'w') as f:
        for k1, (k2, sim) in matches.items():
            f.write(f"{k1} <-> {k2} | Similarity: {sim:.4f}\n")

# def main():
#     parser = argparse.ArgumentParser()
#     parser.add_argument("--bin1", required=True, help="First binary path")
#     parser.add_argument("--bin2", required=True, help="Second binary path")
#     parser.add_argument("--outfile", default="comparison.txt", help="Output file for matches")
#     args = parser.parse_args()

#     # print("[+] Extracting opcodes from:", args.bin1)
#     # corpus1, map1 = extract_all_opcodes(args.bin1)
#     # print("[+] Extracting opcodes from:", args.bin2)
#     # corpus2, map2 = extract_all_opcodes(args.bin2)

#     # print("[+] Building shared opcode vectorizer")
#     # full_corpus = corpus1 + corpus2
#     # vectorizer = CountVectorizer(ngram_range=(1, 2), lowercase=True)
#     # vectorizer.fit(full_corpus)

#     # print("[+] Vectorizing functions")
#     # features1 = vectorize_functions(map1, vectorizer)
#     # features2 = vectorize_functions(map2, vectorizer)

#     # print("[+] Comparing instruction features...")
#     # matches, instruction_score = compare_feature_embeddings(features1, features2)

#     print("[+] Extracting named call graphs")
#     named_edges1 = extract_named_call_graph(args.bin1)
#     named_edges2 = extract_named_call_graph(args.bin2)

#     print_named_call_chain(named_edges1, "BIN1")
#     print_named_call_chain(named_edges2, "BIN2")

#     print("[+] Comparing named call graphs...")
#     graph_score = compare_named_call_graphs(named_edges1, named_edges2)
#     lib_simialrity1 = get_imported_symbols(args.bin1)
#     lib_simialrity2 = get_imported_symbols(args.bin2)
#     print("leb1: ",lib_simialrity1)
#     print("lib2: ",lib_simialrity2)
#     lib_similarity = compute_import_similarity(lib_simialrity1,lib_simialrity2)
#     lib1_strings = extract_clean_static_strings(args.bin1)
#     lib2_strings = extract_clean_static_strings(args.bin2)
#     print("Strings in lib1 ",lib1_strings)
#     print("Strings in lib2 ",lib2_strings)
#     print(type(lib1_strings))
#     static_string_similarity = compare_string_sets(lib1_strings,lib2_strings)

#     # final_score = (instruction_score + graph_score) / 2

#     # write_results(matches, args.outfile)
#     # print(f"\nInstruction Similarity: {instruction_score:.4f}")
#     print(f"Named Call Graph Similarity: {graph_score:.4f}")
#     print(f"Library Similarity: {lib_similarity:.4f}")
#     print("Static string similarity : ", static_string_similarity['overlap_percent'])
#     # print(f"Final Adjusted Binary Similarity: {final_score:.4f}")

# if __name__ == '__main__':
#     main()
