# import angr
# import os
# from difflib import SequenceMatcher

# def get_imported_symbols(binary_path):
#     project = angr.Project(binary_path, auto_load_libs=False)
#     imports = set()
#     for sym in project.loader.main_object.imports.values():
#         imports.add(sym.name)
#     return imports

# def compute_import_similarity(imports1, imports2):
#     if not imports1 or not imports2:
#         return 0.0
#     intersection = imports1.intersection(imports2)
#     union = imports1.union(imports2)
#     return len(intersection) / len(union)
import angr

def get_imported_symbols(binary_path):
    project = angr.Project(binary_path, auto_load_libs=False)
    imports = set(project.loader.main_object.imports.keys())  # Use keys, not values
    return imports

def compute_import_similarity(imports1, imports2):
    if not imports1 or not imports2:
        return 0.0
    intersection = imports1.intersection(imports2)
    union = imports1.union(imports2)
    return len(intersection) / len(union)
# # Example usage
# # bin1 = "nonstripped-complete/coreutils-5.93-O0/basename"
# # bin2 = "nonstripped-complete/coreutils-5.93-O3/cat"

# # imports_bin1 = get_imported_symbols(bin1)
# # imports_bin2 = get_imported_symbols(bin2)

# # similarity = compute_import_similarity(imports_bin1, imports_bin2)

# # print(f"[+] Imports in BIN1 ({len(imports_bin1)}): {sorted(imports_bin1)}")
# # print(f"[+] Imports in BIN2 ({len(imports_bin2)}): {sorted(imports_bin2)}")
# # print(f"[+] Import Similarity Score: {similarity:.4f}")
# import angr
# import capstone
# import re
# from collections import Counter

# def extract_features(binary_path):
#     project = angr.Project(binary_path, auto_load_libs=False)

#     features = {
#         "imported_functions": [],
#         "syscall_patterns": {},
#         "string_constants": [],
#         "magic_numbers": []
#     }

#     # ---------- [1] Imported Function Similarity ----------
#     try:
#         imports = project.loader.main_object.imports
#         features["imported_functions"] = sorted([sym.name for sym in imports.values()])
#     except Exception as e:
#         features["imported_functions"].append(f"Error: {str(e)}")

#     # ---------- [2] System Call Patterns ----------
#     syscall_counts = Counter()
#     try:
#         cfg = project.analyses.CFGFast()
#         for func in cfg.functions.values():
#             for block in func.blocks:
#                 for insn in block.capstone.insns:
#                     if 'syscall' in insn.mnemonic:
#                         syscall_counts[insn.mnemonic] += 1
#     except Exception as e:
#         syscall_counts["error"] = str(e)

#     features["syscall_patterns"] = dict(syscall_counts)

#     # ---------- [3] String Constant Similarity ----------
#     try:
#         string_literals = project.loader.main_object.memory.findall(b"[\x20-\x7E]{4,}", maxlen=100)
#         for s in string_literals:
#             string_val = s.decode(errors="ignore").strip()
#             if len(string_val) > 0:
#                 features["string_constants"].append(string_val)
#     except Exception as e:
#         features["string_constants"].append(f"Error: {str(e)}")

#     # ---------- [4] Magic Number Usage ----------
#     try:
#         magic_constants = set()
#         for sect in project.loader.main_object.sections:
#             if sect.is_executable:
#                 data = sect.content
#                 md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
#                 for insn in md.disasm(data, sect.vaddr):
#                     matches = re.findall(r'0x[0-9a-fA-F]+', insn.op_str)
#                     for m in matches:
#                         magic_constants.add(m.lower())
#         features["magic_numbers"] = sorted(list(magic_constants))
#     except Exception as e:
#         features["magic_numbers"].append(f"Error: {str(e)}")

#     return features

# # Example usage
# if __name__ == "__main__":
#     import sys
#     import json
#     if len(sys.argv) != 2:
#         print("Usage: python external_features.py <binary_path>")
#     else:
#         features = extract_features(sys.argv[1])
#         print(json.dumps(features, indent=2))
