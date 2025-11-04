import os
import argparse
from lib_similarity import *
from static_strings import *
from call_graphs import *
from semantic_similarity import *
from CFGMetrics import *
from unique_func import *
import logging

# Suppress all logging below ERROR level for angr and cle
logging.getLogger('cle').setLevel(logging.ERROR)
logging.getLogger('angr').setLevel(logging.ERROR)
logging.getLogger('pyvex').setLevel(logging.ERROR)
logging.getLogger('claripy').setLevel(logging.ERROR)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin1", required=True, help="First binary path")
    parser.add_argument("--bin2", required=True, help="Second binary path")
    # parser.add_argument("--outfile", default="comparison.txt", help="Output file for matches")

    args = parser.parse_args()
    print("[+] Extracting named call graphs")
    named_edges1 = extract_named_call_graph(args.bin1)
    named_edges2 = extract_named_call_graph(args.bin2)
    # print_named_call_chain(named_edges1, "BIN1")
    # print_named_call_chain(named_edges2, "BIN2")
    print("[+] Comparing named call graphs...")
    graph_score = compare_named_call_graphs(named_edges1, named_edges2)
    lib_simialrity1 = get_imported_symbols(args.bin1)
    lib_simialrity2 = get_imported_symbols(args.bin2)
    # print(lib_simialrity1)
    code_strings1,comments1 = extract_code_and_comment_strings(args.bin1)
    code_strings2,comments2 = extract_code_and_comment_strings(args.bin2)
    # print("output is : ",code_strings1)
    # print("output is : ",code_strings2)
    # print("comment is : ",comments1)
    # print("comment is : ",comments2)
    cfg_metric1 = extract_cfg_metrics(args.bin1)
    cfg_metric2 = extract_cfg_metrics(args.bin2)
    # for i in cfg_metric1:
    #     print(i,"      ",cfg_metric1[i])
    # print(cfg_metric1)
    # print(cfg_metric2)
    func1 = get_user_defined_functions(args.bin1)
    func2 = get_user_defined_functions(args.bin2)
    # print("func1 : ",func1)
    # print("func2 : ",func2)
    # print("leb1: ",lib_simialrity1)
    # print("lib2: ",lib_simialrity2)
    lib_similarity = compute_import_similarity(lib_simialrity1,lib_simialrity2)
    static_string_similarity = compare_string_sets(code_strings1,code_strings2)
    semantic_similarity = are_sentences_semantically_similar('.'.join(comments1),'.'.join(comments2))
    cfg_metric = compare_cfg_vectors(cfg_metric1,cfg_metric2)
    func_similarity = user_function_overlap_percent(func1,func2)
    print(f"Named Call Graph Similarity: {graph_score:.4f}")
    print(f"Library Similarity: {lib_similarity:.4f}")
    print("Static string similarity:", round(static_string_similarity['overlap_percent'], 4))
    # print("Import similarity:", round(lib_similarity, 4))
    print("CFG metric:", round(cfg_metric, 4))
    print("Comments and help similarity:", round(semantic_similarity, 4))
    print("Function similarity:", round(func_similarity, 4))
    pass



if __name__ == '__main__':
    main()

# import os
# import argparse
# import logging
# from concurrent.futures import ProcessPoolExecutor, as_completed
# from lib_similarity import *
# from static_strings import *
# from call_graphs import *
# from semantic_similarity import *
# from CFGMetrics import *
# from unique_func import *

# # Suppress warnings from angr, cle, pyvex, claripy
# for mod in ['cle', 'angr', 'pyvex', 'claripy']:
#     logging.getLogger(mod).setLevel(logging.ERROR)

# def extract_all_features(binary_path):
#     return {
#         "named_edges": extract_named_call_graph(binary_path),
#         "imported_symbols": get_imported_symbols(binary_path),
#         "code_strings": extract_code_and_comment_strings(binary_path)[0],
#         "comments": extract_code_and_comment_strings(binary_path)[1],
#         "cfg_metrics": extract_cfg_metrics(binary_path),
#         "user_funcs": get_user_defined_functions(binary_path)
#     }

# def main():
#     parser = argparse.ArgumentParser()
#     parser.add_argument("--bin1", required=True, help="First binary path")
#     parser.add_argument("--bin2", required=True, help="Second binary path")
#     args = parser.parse_args()

#     bin1, bin2 = args.bin1, args.bin2

#     # Parallel feature extraction
#     print("[+] Extracting features in parallel...")
#     with ProcessPoolExecutor() as executor:
#         futures = {
#             executor.submit(extract_all_features, binary): binary
#             for binary in [bin1, bin2]
#         }

#         results = {}
#         for future in as_completed(futures):
#             binary = futures[future]
#             results[binary] = future.result()

#     features1 = results[bin1]
#     features2 = results[bin2]

#     # Perform similarity comparisons
#     print("[+] Comparing features...")
#     graph_score = compare_named_call_graphs(features1["named_edges"], features2["named_edges"])
#     lib_similarity = compute_import_similarity(features1["imported_symbols"], features2["imported_symbols"])
#     static_string_similarity = compare_string_sets(features1["code_strings"], features2["code_strings"])
#     semantic_similarity = are_sentences_semantically_similar(
#         ".".join(features1["comments"]),
#         ".".join(features2["comments"])
#     )
#     cfg_similarity = compare_cfg_vectors(features1["cfg_metrics"], features2["cfg_metrics"])
#     func_similarity = user_function_overlap_percent(features1["user_funcs"], features2["user_funcs"])

#     # Output results
#     print(f"Named Call Graph Similarity: {graph_score:.4f}")
#     print(f"Library Similarity: {lib_similarity:.4f}")
#     print(f"Static String Similarity: {static_string_similarity['overlap_percent']}")
#     print(f"CFG Similarity: {cfg_similarity}")
#     print(f"Comment/Help Text Semantic Similarity: {semantic_similarity}")
#     print(f"User Function Similarity: {func_similarity}")

# if __name__ == '__main__':
#     main()
