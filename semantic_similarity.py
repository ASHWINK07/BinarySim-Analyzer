# from sentence_transformers import SentenceTransformer, util

# # Load model (only once)
# model = SentenceTransformer('sentence-transformers/all-mpnet-base-v2')

# def are_comments_semantically_similar(comment_set1, comment_set2, threshold=0.8):
#     # Combine comments into a single paragraph each
#     text1 = " ".join(comment_set1)
#     text2 = " ".join(comment_set2)

#     # Generate embeddings
#     emb1 = model.encode(text1, convert_to_tensor=True)
#     emb2 = model.encode(text2, convert_to_tensor=True)

#     # Compute cosine similarity
#     sim = float(util.pytorch_cos_sim(emb1, emb2)[0][0])
#     return sim >= threshold, round(sim, 4)

# comments_a = [
#     "This function initializes the logger.",
#     "Sets log level and configures handlers."
# ]

# comments_b = [
#     "Configure log settings for output.",
#     "Initialize logging with handlers and levels."
# ]

# is_similar, score = are_comments_semantically_similar(comments_a, comments_b)
# print("Semantically Same:", is_similar)
# print("Similarity Score:", score)


# from sentence_transformers import SentenceTransformer
# from scipy.spatial.distance import cosine

# # Load a pre-trained model (e.g., "all-MiniLM-L6-v2" for lightweight usage)
# model = SentenceTransformer('all-MiniLM-L6-v2')

# def are_sentences_semantically_similar(sentence1, sentence2, threshold=0.7):
#     # Encode sentences to get their embeddings
#     embeddings = model.encode([sentence1, sentence2])
    
#     # Calculate cosine similarity (1 - cosine distance)
#     similarity = 1 - cosine(embeddings[0], embeddings[1])
    
#     # Check if similarity meets the threshold
#     return similarity >= threshold, float(similarity)

# # Example usage
# sentence_a = "The cat sits on the mat."
# sentence_b = "A feline is resting on the rug."

# is_same, similarity_score = are_sentences_semantically_similar(sentence_a, sentence_b)

# print(f"Sentences are semantically similar: {is_same}")
# print(f"Similarity score: {similarity_score:.4f}")



from sentence_transformers import CrossEncoder

# Load a specialized semantic similarity model
model = CrossEncoder('cross-encoder/stsb-roberta-large')
# model = CrossEncoder('cross-encoder/nli-deberta-v3-large')

def are_sentences_semantically_similar(sentence1, sentence2, threshold=0.75):
    """
    Compare two sentences using a cross-encoder model for higher accuracy
    
    Returns:
    - is_same (bool): Whether sentences are semantically equivalent
    - confidence (float): Similarity score (0-1)
    - classification (str): Human-readable similarity category
    """
    # Get prediction score (0-1)
    score = model.predict([[sentence1, sentence2]])[0]
    return score
