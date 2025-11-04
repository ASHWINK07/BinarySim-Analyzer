# # import angr
# # import re
# # import os

# # def extract_static_strings(binary_path):
# #     if not os.path.isfile(binary_path):
# #         raise FileNotFoundError(f"Binary not found: {binary_path}")

# #     project = angr.Project(binary_path, auto_load_libs=False)

# #     static_strings = set()

# #     # Read from .rodata, .data, and .text sections
# #     for section in project.loader.main_object.sections:
# #         if section.name in ['.rodata', '.data', '.text'] and section.is_readable:
# #             start = section.vaddr
# #             size = section.memsize
# #             try:
# #                 bytes_data = project.loader.memory.load(start, size)
# #                 found = re.findall(rb'[\x20-\x7e]{4,}', bytes_data)
# #                 for s in found:
# #                     try:
# #                         decoded = s.decode('utf-8')
# #                         static_strings.add(decoded)
# #                     except UnicodeDecodeError:
# #                         continue
# #             except Exception as e:
# #                 print(f"[!] Failed to read section {section.name}: {e}")

# #     # Optionally: scan assembly for string constants in cmp/mov/lea (very heuristic)
# #     cfg = project.analyses.CFGFast(normalize=True)

# #     for func in cfg.kb.functions.values():
# #         for block in func.blocks:
# #             for instr in block.capstone.insns:
# #                 if instr.mnemonic in {'cmp', 'mov', 'lea'}:
# #                     matches = re.findall(r'"([^"]+)"', instr.op_str)
# #                     static_strings.update(matches)

# #     return sorted(static_strings)
# import angr
# import re
# import os
# import string

# import angr
# import re
# import os
# import string

# def is_code_string(s):
#     """Heuristically decide if string is used in logic, config, or error handling."""
#     if len(s) < 4:
#         return False
#     if not any(c.isalpha() for c in s):
#         return False
#     if re.fullmatch(r'%[sdxucfp]+(,? ?)*', s.strip('% ,')):  # format-only
#         return False
#     if re.match(r'[\[\]<>\|\^\$@=!\\]{3,}', s):  # likely junk
#         return False
#     return True

# def is_comment_string(s):
#     """Check if the string looks like help text, documentation, version info, etc."""
#     lower_s = s.lower()
#     return any(kw in lower_s for kw in [
#         'usage:', 'version', 'written by', 'report bugs', 'gnu', 'free software',
#         'copyright', 'no warranty', 'this is free', '--help', 'examples:', 'try `'
#     ])

# def extract_code_and_comment_strings(binary_path):
#     if not os.path.isfile(binary_path):
#         raise FileNotFoundError(f"Binary not found: {binary_path}")

#     project = angr.Project(binary_path, auto_load_libs=False)

#     code_strings = set()
#     comment_strings = set()

#     for section in project.loader.main_object.sections:
#         if section.name in ['.rodata', '.data', '.text'] and section.is_readable:
#             start = section.vaddr
#             size = section.memsize
#             try:
#                 data = project.loader.memory.load(start, size)
#                 strings_found = re.findall(rb'[\x20-\x7e]{4,}', data)
#                 for s in strings_found:
#                     try:
#                         decoded = s.decode('utf-8').strip()
#                         if not decoded:
#                             continue
#                         if is_comment_string(decoded):
#                             comment_strings.add(decoded)
#                         elif is_code_string(decoded):
#                             code_strings.add(decoded)
#                     except UnicodeDecodeError:
#                         continue
#             except Exception as e:
#                 print(f"[!] Failed to read section {section.name}: {e}")

#     return sorted(code_strings), sorted(comment_strings)


# def compare_string_sets(lib1_strings, lib2_strings):
#     set1 = set(lib1_strings)
#     set2 = set(lib2_strings)

#     intersection = set1 & set2
#     union = set1 | set2

#     jaccard_similarity = len(intersection) / len(union) if union else 1.0
#     overlap_percent = len(intersection) / min(len(set1), len(set2)) if min(len(set1), len(set2)) > 0 else 1.0

#     return {
#         "jaccard_similarity": round(jaccard_similarity, 4),
#         "overlap_percent": round(overlap_percent * 100, 2),
#         "common_strings": sorted(list(intersection)),
#         "unique_to_lib1": sorted(list(set1 - set2)),
#         "unique_to_lib2": sorted(list(set2 - set1))
#     }
import angr
import re
import os
import string

def is_junk_string(s):
    """Identify and filter out junk strings"""
    # Strings without vowels (likely not natural language)
    if len(s) < 4:
        return True
    if not any(c.isalpha() for c in s):
        return True
    if not any(char in 'aeiouAEIOU' for char in s.lower()):
        return True
        
    # Strings with too many special characters
    if sum(1 for c in s if c in string.punctuation) > len(s)/2:
        return True
        
    # Strings that look like hex dumps
    if re.fullmatch(r'[0-9A-Fa-f]{8,}', s):
        return True
        
    # Strings that look like memory addresses
    if re.match(r'^(0x)?[0-9a-f]{8,}$', s, re.IGNORECASE):
        return True
        
    # Strings that look like assembly patterns
    if re.search(r'[\[\]<>$@\\|^]{3,}', s):
        return True
        
    return False

def is_comment_string(s):
    """Check if the string looks like help text, documentation, version info, etc."""
    lower_s = s.lower()
    return any(kw in lower_s for kw in [
        'usage:', 'version', 'written by', 'report bugs', 'gnu', 'free software',
        'copyright', 'no warranty', 'this is free', '--help', 'examples:', 'try `',
        'output', 'input', 'command', 'option', 'description', 'license', 'author'
    ])

def extract_code_and_comment_strings(binary_path):
    if not os.path.isfile(binary_path):
        raise FileNotFoundError(f"Binary not found: {binary_path}")

    project = angr.Project(binary_path, auto_load_libs=False)

    code_strings = set()
    comment_strings = set()

    # Read from .rodata, .data, and .text sections
    for section in project.loader.main_object.sections:
        if section.name in ['.rodata', '.data', '.text'] and section.is_readable:
            start = section.vaddr
            size = section.memsize
            try:
                data = project.loader.memory.load(start, size)
                # Find all strings of at least 4 printable characters
                strings_found = re.findall(rb'[\x20-\x7e]{4,}', data)
                for s in strings_found:
                    try:
                        decoded = s.decode('utf-8').strip()
                        if not decoded:
                            continue
                            
                        # Skip junk strings
                        if is_junk_string(decoded):
                            continue
                            
                        # Classify as comment or code string
                        if is_comment_string(decoded):
                            comment_strings.add(decoded)
                        else:
                            code_strings.add(decoded)
                    except UnicodeDecodeError:
                        continue
            except Exception as e:
                print(f"[!] Failed to read section {section.name}: {e}")

    return sorted(code_strings), sorted(comment_strings)

def compare_string_sets(lib1_strings, lib2_strings):
    set1 = set(lib1_strings)
    set2 = set(lib2_strings)

    intersection = set1 & set2
    union = set1 | set2

    jaccard_similarity = len(intersection) / len(union) if union else 1.0
    overlap_percent = len(intersection) / min(len(set1), len(set2)) if min(len(set1), len(set2)) > 0 else 1.0

    return {
        "jaccard_similarity": round(jaccard_similarity, 4),
        "overlap_percent": round(overlap_percent * 100, 2),
        "common_strings": sorted(list(intersection)),
        "unique_to_lib1": sorted(list(set1 - set2)),
        "unique_to_lib2": sorted(list(set2 - set1))
    }